# Windows and macOS CLI preview

Version 0.1.5 is in development. Both clients run TrustTunnel in the
foreground. Stop the active session before switching modes.

| Command | Traffic | Privileges |
|---|---|---|
| `connect FR` | System traffic matching the VPN routes, using Wintun or utun | Windows administrator or `sudo -v` on macOS |
| `connect FR --socks5` | Applications configured for `socks5h://127.0.0.1:1080` | Normal user |
| `check FR` | One anonymous health request through a temporary SOCKS5 proxy | Normal user |

The [system tunnel](#system-tunnel) is experimental and needs live testing
on each platform. The preview has no persistent kill switch, background
service or saved login.

**Change from the first preview** — `connect FR` now starts the system
tunnel. `connect FR --tun` explicitly requests the same mode. Scripts and
applications that need a proxy must pass `--socks5`. Missing privileges
stop the command without starting a proxy.

## Try a test bundle

Download the artifact for your machine from a successful **Native CLI tests**
run in GitHub Actions. Windows x64 uses a ZIP file. macOS uses a tar archive
for Apple Silicon (`aarch64`) or Intel (`x86_64`). These are development
builds without publisher signing or Apple notarization. Verify the source
and workflow run before using a bundle. Extract the entire directory and
keep the CLI and its companion engine together. On Windows also keep
`wintun.dll` in that directory. Use a trusted local directory that other
users cannot modify. The bundle does not change `PATH`.

Open a terminal in the extracted directory. Start with `status`, which
needs neither a network nor an account. Use an active DexGram account for
the remaining checks. The prompt hides the 16-digit number. Do not put
it on the command line. The first examples exercise the proxy without
elevated privileges. For a full VPN, see [System tunnel](#system-tunnel).

### Windows PowerShell

```powershell
.\dexgram-vpn.exe --version
.\trusttunnel_client.exe --version
.\dexgram-vpn.exe status --json
.\dexgram-vpn.exe list
.\dexgram-vpn.exe check FR
.\dexgram-vpn.exe connect FR --socks5
```

From a second PowerShell window in the same directory, inspect and stop
the session.

```powershell
.\dexgram-vpn.exe status --json
.\dexgram-vpn.exe disconnect
.\dexgram-vpn.exe status --json
```

### macOS Terminal

```sh
./dexgram-vpn --version
./trusttunnel_client --version
./dexgram-vpn status --json
./dexgram-vpn list
./dexgram-vpn check FR
./dexgram-vpn connect FR --socks5
```

From a second terminal in the same directory, inspect and stop the session.

```sh
./dexgram-vpn status --json
./dexgram-vpn disconnect
./dexgram-vpn status --json
```

### What to verify

1. A fresh profile reports `{"version":1,"state":"disconnected"}`.
   `list` and its alias `servers` fetch the catalog without registering
   a device. Choose a country included in your plan.
2. `check FR` selects a gateway, requests VPN credentials, verifies the
   anonymous `/health` endpoint via a temporary SOCKS5 proxy, then stops it.
   This can register a device. The personal installation keeps the same UUID.
3. `connect FR --socks5` keeps the proxy running in the foreground. You
   can replace `FR` with `Paris`, `--city "Silicon Valley"` or `--server DOMAIN`.
   A pinned server disables fallback. `--ipv4-only` changes the address
   family used to reach the gateway.
4. Wait for `connected` before using the proxy. The default URI for
   applications that support remote DNS is `socks5h://127.0.0.1:1080`.
   Use `connect FR --socks5 --port 1081` to choose another port. The
   listener has no local authentication. Other applications and users on
   the same host may be able to use it.
5. Interrupt and restore the network. A recovered connection requires
   another successful traffic check. A second `connect` or `check` cannot
   replace a running session. Stop the first one before changing servers.
6. Press Ctrl+C in the first terminal or run `disconnect` in another.
   The latter requests shutdown. Wait for the foreground command to exit,
   then verify that `status --json` returns `disconnected` again.

## System tunnel

Use a local console. Stop other VPNs and disconnect the SOCKS5 proxy first.
The tunnel changes routes and DNS for the whole machine, including other
users. A remote administration session could lose connectivity. Check the
current network settings before connecting. Normal traffic can resume
outside the VPN after a failure or disconnect. Avoid sensitive traffic
during these tests.

Use the complete bundle with TrustTunnel `1.3.0-dexgram.2`. The CLI
requires the built-in API for this mode. Unset `DEXGRAM_BACKEND_URL`
if you customized it. With `connect`, `--client` and `--port` require `--socks5`.
`--ipv4-only` limits the gateway connection and leaves the system routes
unchanged from the normal TUN configuration.

### Windows x64

Open PowerShell **as administrator** under the same Windows account.
Change to the extracted directory. Verify the Wintun signature is `Valid`
before connecting.

```powershell
Get-AuthenticodeSignature -FilePath .\wintun.dll
.\dexgram-vpn.exe connect FR
```

TrustTunnel loads the bundled driver and creates the `DexGram VPN` adapter.
The first connection can install the Wintun driver. No separate WireGuard
installation is required. The driver package may stay installed after the
temporary adapter is closed. In another PowerShell window using the same
account, inspect the connection and request an orderly stop.

```powershell
.\dexgram-vpn.exe status --json
Get-NetAdapter -Name 'DexGram VPN'
Get-NetRoute -InterfaceAlias 'DexGram VPN'
Get-DnsClientServerAddress -InterfaceAlias 'DexGram VPN'
.\dexgram-vpn.exe disconnect
```

### macOS on Apple Silicon or Intel

Run these commands as the regular user in one Terminal window. The first
authorizes `sudo` in that terminal. Only the bundled engine runs as root.
The CLI never reads the administrator password. Running the whole CLI as
root would select a different profile and is rejected for system tunnels.

```sh
sudo -v
./dexgram-vpn connect FR
```

macOS assigns an available `utunN` interface. No additional driver is
packaged. Other applications can own existing utun interfaces. In a second
terminal, check the route and DNS settings and request shutdown.

```sh
./dexgram-vpn status --json
route -n get 1.1.1.1
scutil --dns
./dexgram-vpn disconnect
```

### Live tunnel checklist

1. Confirm `status --json` reports `connected` with `connection.mode` set
   to `tun` and no proxy port. The CLI waits for gateway and local setup,
   then sends an anonymous HTTPS health request bound to the tunnel IPv4
   address and, on macOS, the assigned interface name.
2. Verify public IPv4 traffic with an application that has no proxy set.
   Check IPv6 separately on a dual-stack network. TrustTunnel requests
   `0.0.0.0/0` and `2000::/3` with local, private, reserved IPv4 ranges and
   gateway addresses excluded. It requests its default DNS servers. The
   engine reports whether DNS setup succeeded. On macOS this confirms
   initialization of the DNS manager, which applies changes asynchronously.
   One health request cannot prove that all traffic and DNS use the tunnel.
3. Interrupt and restore the local network. Confirm `recovering` is
   followed by a new traffic check before `connected` returns. The
   supervisor stops if setup or verification fails. TUN never retries
   through a different gateway or falls back to SOCKS5.
4. Test both `disconnect` and Ctrl+C in separate sessions. After the first
   terminal exits, check `status --json`, routes and DNS against the initial
   settings. Reconnecting should reuse the existing device ID.
5. After a crash or forced termination, check the operating system's
   network settings even if the CLI reports `disconnected`. If routing or
   DNS remains stale, stop the remaining VPN process and reconnect the
   affected network interface before resuming normal work.

## Calling the CLI from a GUI

Run the bundled CLI by absolute path in the same user account. On startup,
query `status --json`, then repeat after actions and while the window is open.
Read the exit status and JSON version. An unreadable reply or `unavailable`
means that the connection state is unknown. A successful status query
describes the last confirmed state and does not send a new health request.

For `list --json`, `servers --json`, `check` and `connect`, a GUI can supply
one account line using a private pipe with `--account-stdin`. Close the input
after the line and drain stdout and stderr separately. JSON listings require
this option because there is no saved account. Keep the foreground process
alive for the session. A GUI should remain unprivileged. Transparent
system tunnels need a future Windows service or macOS privileged helper.
Never parse engine logs or read the state files as a GUI API.

## Engine and local state

The bundle includes **TrustTunnel Client 1.3.0-dexgram.2**. The upstream
1.3.0 console client opens a seekable TOML file. The DexGram build adds a
private stdin mode for these platforms. The CLI starts the companion beside
its own executable and checks the protocol before logging in. Use
`--client PATH` only for SOCKS5 with a trusted, compatible build. The
engine receives the VPN username and password. A stock 1.3.0 binary cannot
use this mode.

- The CLI sends a four-byte big-endian size followed by at most 4 MiB of
  TOML to the child. Closing the pipe requests orderly shutdown even if
  the parent exits unexpectedly. The child reports a small set of state
  events and numeric stop codes. The CLI discards raw engine diagnostics.
- The API session logs out before the engine receives its configuration.
  The CLI keeps account numbers, API tokens and VPN credentials out of
  arguments, environment variables, state files and status replies.
- Windows uses `%LOCALAPPDATA%\DexGram VPN`. macOS uses
  `~/Library/Application Support/DexGram VPN`. Keep the private `device-id`
  file. Deleting it can consume another device slot. Restore a damaged ID
  from a trusted backup.
- A per-user lock identifies the active foreground process. A separate
  lock protects the bounded public snapshot in `status.json`. Normal
  shutdown clears it. A crash can leave the last public server details on
  disk. The next query ignores and clears an unlocked snapshot.
- A second system tunnel is rejected across users. The engine holds a
  Windows global mutex or a macOS file lock until network teardown.
  `status` and `disconnect` operate on the invoking user's supervisor.

## Wintun distribution

The Windows bundle includes the unchanged AMD64 DLL from
[Wintun 0.14.1](https://www.wintun.net/). Its **Prebuilt Binaries License**
is in `Wintun-LICENSE.txt` beside the DLL. Section 3(d) permits distribution
alongside software that uses Wintun only through the permitted API.
Keep the DLL intact, retain its notices and include the separate license
when redistributing the Windows bundle. Do not distribute the DLL on its
own or imply endorsement. The Apache 2.0 license covers DexGram and
TrustTunnel. Wintun's source code has its own GPL 2.0 terms.

## Build and test from source

On a native runner with Rust 1.88 and Python 3.13, select the appropriate
package. For a macOS example, run the following from the repository root.

```sh
cargo test --locked -p dexgram-cli-macos -p dexgram-cli-support -p dexgram-core
cargo build --locked -p dexgram-cli-macos
cargo build --locked -p dexgram-cli-support --features foreground --example trusttunnel-fixture
python3 tests/native.py target/debug/dexgram-vpn-macos target/debug/examples/trusttunnel-fixture
```

On Windows use PowerShell.

```powershell
cargo test --locked -p dexgram-cli-windows -p dexgram-cli-support -p dexgram-core
cargo build --locked -p dexgram-cli-windows
cargo build --locked -p dexgram-cli-support --features foreground --example trusttunnel-fixture
python tests/native.py target/debug/dexgram-vpn-windows.exe target/debug/examples/trusttunnel-fixture.exe
```

This suite uses a local API and a test peer with synthetic credentials.
It needs no subscription. The fixture never forwards traffic. Add
`--engine PATH` to check the actual bundled engine with valid, malformed
and truncated input. This validates TUN configurations offline and exercises
preflight with empty input. The test never requests an adapter or changes
routes or DNS. It also starts the SOCKS5 engine, observes the start of a TLS
handshake on loopback and closes the input pipe. The peer sends no
certificate, so this test cannot confirm a live VPN session. Never install
the fixture as a VPN engine.

On Linux, build both command parsers and the fixture to exercise the shared
foreground logic. These executables use the Linux host's process and socket
APIs. Run the native workflow to test Windows and macOS behavior.

```sh
cargo build --locked -p dexgram-cli-windows -p dexgram-cli-macos
cargo build --locked -p dexgram-cli-support --features foreground --example trusttunnel-fixture
for platform in windows macos; do
    python3 tests/native.py "target/debug/dexgram-vpn-$platform" target/debug/examples/trusttunnel-fixture
done
```

The build recipe lives in `.github/workflows/native-cli.yml`. It runs
`scripts/prepare-native-engine.py target/tt --export-recipes` once in a
clean build tree, verifies the source and provider archives and applies
the console patch. Windows adds `--wintun-amd64` to verify the official ZIP,
extract the signed DLL and retain its license. The runner checks the
Authenticode signature. The Windows CLI checks the DLL's SHA-256 digest
before each TUN launch. CMake builds the `trusttunnel_client` target with
MSVC on Windows and Clang on macOS. Upstream engine dependencies use
Rust 1.95 in a separate build step. DexGram stays on Rust 1.88.
The workflow uploads test bundles with their notices and licenses. It
never publishes a release.
