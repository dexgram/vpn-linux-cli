# Windows and macOS CLI preview

Version 0.1.5 is in development. The [Windows service](#windows-service)
and installed [macOS helper](#macos-on-apple-silicon-or-intel) keep a verified
system connection running after the CLI exits. Portable sessions without
a service run in the foreground. Stop the active session before switching
modes. See the [desktop alpha guide](native-desktop.md) for installers.

| Command | Traffic | Privileges |
|---|---|---|
| `connect FR` | System traffic matching the VPN routes, using Wintun or utun | Service owner or, without a service, Windows administrator or `sudo -v` on macOS |
| `connect FR --require-service` | Managed TUN only, with experimental system filters | Service owner |
| `connect FR --foreground` | Wintun directly in PowerShell, even with the service installed | Windows administrator |
| `connect FR --socks5` | Applications configured for `socks5h://127.0.0.1:1080` | Normal user |
| `check FR` | One anonymous health request through a temporary SOCKS5 proxy | Normal user |

The [system tunnel](#system-tunnel) is experimental and needs live testing
on each platform. Only managed sessions have an experimental system kill
switch. Neither implementation provides boot-time lockdown.

**Change from the first preview** — `connect FR` now starts the system
tunnel. `connect FR --tun` explicitly requests the same mode. Scripts and
applications that need a proxy must pass `--socks5`. Missing privileges
stop the command without starting a proxy.

## Choose the VPN protocol

`check` and `connect` default to `--protocol auto` for SOCKS5, the system
tunnel and both services. The CLI starts with HTTP/3 over QUIC. If
the initial gateway probe fails or times out, it stops the engine and tries
HTTP/2 over TCP on the same server. An authentication or certificate error
ends the attempt.

Use `check FR --protocol http2` to skip QUIC or `check FR --protocol http3`
to require it. Run `status` during a connection to see the active protocol.
Run `exit-ip --json` to [check the public address](cli-json.md#exit-ip) over
a connected TUN. This command contacts checkip.dexgram.app separately.
The JSON v1 output is unchanged. Use the CLI and engine from the same
bundle. [Update the installed Windows service](#uninstall) too.

For a persistent choice create a personal `config.toml` in the following
location. The file is optional and accepts only `protocol`. Keep your
login in the OS credential store.

- Windows reads `%LOCALAPPDATA%\DexGram VPN\config.toml`. When using the
  service, the regular CLI reads the file and sends the validated choice.
- macOS reads `~/Library/Application Support/DexGram VPN/config.toml`.
  Use permissions `0700` for the directory and `0600` for the file.

```toml
protocol = "http3"
```

Use `"http2"` for TCP or `"auto"` for automatic selection. An explicit
`--protocol` takes precedence for one session and leaves the file unchanged.
Stop a foreground session before changing protocols. A manually created
`config.toml` stays in place during removal.

## Try a test bundle

Download the artifact for your machine from a successful **Native clients and installers**
run in GitHub Actions. Windows x64 uses a ZIP file. macOS uses a tar archive
for Apple Silicon (`aarch64`) or Intel (`x86_64`). These are development
builds without publisher signing or Apple notarization. Verify the source
and workflow run before using a bundle. Extract the entire directory and
keep the CLI and its companion engine together. On Windows also keep
`wintun.dll` in that directory. Use a trusted local directory that other
users cannot modify. Keep `dexgram-bundle.json` for installation and removal.
The inventory detects changes to the files. It cannot authenticate the
publisher. The bundle does not change `PATH`.

Open a terminal in the extracted directory. Check that `--help` lists
`login` and `logout`. Earlier 0.1.5 bundles lack these commands. Start
with `status`, which needs neither a network nor an account. Use an active
DexGram account for the remaining checks. The examples below exercise the
proxy without elevated privileges. For a full VPN, see [System tunnel](#system-tunnel).

### Save or forget an account

Run `login` as your regular user. Type or paste your 16-digit DexGram
account number and press Enter. Each character appears as `*`. Spaces
and hyphens are accepted. Never type the number as a command argument.

The CLI verifies the number with the API, closes the test session and saves
the number in Windows Credential Manager or your macOS login keychain.
A failed authentication leaves your previous login intact. Neither `login`
nor `list` starts the engine or registers a device.

- `list`, `servers`, `check` and `connect` reuse this login in new terminals
  under the same OS account. The OS may ask you to unlock the store.
- To try the VPN without saving a number, skip `login`. Interactive commands
  prompt when no account is saved. To override a saved account once, pass
  one line through a private pipe with `--account-stdin`. Only `login` saves it.
- `logout` removes the saved number for the current API without contacting
  the server. It keeps the device ID and any active connection. Use
  `disconnect` to stop the tunnel.

### Windows PowerShell

```powershell
.\dexgram-vpn.exe --version
.\dexgram-vpn.exe --help
.\trusttunnel_client.exe --version
.\dexgram-vpn.exe status --json
.\dexgram-vpn.exe login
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

If your terminal cannot read the masked input, use an interactive PowerShell
window. In [PowerShell 7.1 or later](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/read-host#-maskinput)
you can also let PowerShell prompt and pass the number directly to the CLI.

```powershell
Read-Host "DexGram account number" -MaskInput | .\dexgram-vpn.exe login --account-stdin
```

To forget the number, run `.\dexgram-vpn.exe logout`.

### macOS Terminal

```sh
./dexgram-vpn --version
./dexgram-vpn --help
./trusttunnel_client --version
./dexgram-vpn status --json
./dexgram-vpn login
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

To forget the number, run `./dexgram-vpn logout` as your regular user.

### What to verify

1. A fresh profile reports `{"version":1,"state":"disconnected"}`.
   After `login`, open another terminal as the same user. Run `list --json`
   and confirm that the catalog appears without another account prompt.
   Choose a country included in your plan.
2. `check FR` selects a gateway, requests VPN credentials, verifies the
   anonymous `/health` endpoint via a temporary SOCKS5 proxy, then stops it.
   This can register a device. The personal installation keeps the same UUID.
3. `connect FR --socks5` keeps the proxy running in the foreground. You
   can replace `FR` with `Paris`, `--city "Silicon Valley"` or `--server DOMAIN`.
   A pinned server prevents a switch to an alternate gateway. Automatic
   selection can still retry HTTP/2 on that server. `--ipv4-only` changes
   the address family used to reach the gateway.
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
current network settings before connecting. Avoid sensitive traffic during
these tests. Foreground tunnels can lose protection when the engine fails.
Managed sessions can leave traffic blocked after a failure. Check routes
and DNS before using `disconnect` to release filters and allow direct access.
The first disconnect can report the previous error. Verify `status --json`
afterwards and retry recovery if it still reports `unavailable`.

Use the complete bundle with TrustTunnel `1.3.0-dexgram.3`. The CLI
requires the built-in API for this mode. Unset `DEXGRAM_BACKEND_URL`
if you customized it. With `connect`, `--client` and `--port` require `--socks5`.
`--ipv4-only` limits the gateway connection and leaves the system routes
unchanged from the normal TUN configuration.

Use `connect FR --require-service` to reject a missing service or an
unprotected response. For a protected switch, add `--replace-server` with
the current `server.domain` from a connected TUN snapshot. Select the
replacement destination with the usual country or server options.
The service checks the current gateway again before retiring the old
engine. See [protection and recovery](native-desktop.md#system-tunnels).

### Windows service

The desktop installer already registers this service. The following
installation procedure is for a portable bundle on a clean machine.

On Windows x64, use a trusted, complete ZIP. Open PowerShell **as
administrator** under the same account that will use the CLI. Change to
the extracted directory. Check that the Wintun signature is `Valid` before
installing the machine service.

```powershell
Get-AuthenticodeSignature -FilePath .\wintun.dll
.\dexgram-vpn.exe service install
.\dexgram-vpn.exe service status
```

The installer copies the bundle into a fresh `DexGram VPN` directory in
Program Files. The `DexGramVPN` service starts with Windows. It stays idle
until you request a tunnel. Restarting Windows does not reconnect the VPN.
Installation reserves control for the account that ran the installer.

Open a **regular PowerShell** under that same account. From the extracted
directory, or from the installed directory, run the following commands.

```powershell
.\dexgram-vpn.exe login
.\dexgram-vpn.exe connect FR
.\dexgram-vpn.exe status --json
.\dexgram-vpn.exe disconnect
```

Skip `login` if you already saved your account. `connect` waits for the
gateway, interface and tunnel-bound health check, then returns control to
PowerShell. You can close the window and use `status` or `disconnect` from
a new one. `disconnect` waits for the engine to exit. The service stays
available for the next command. Use the full path if you are elsewhere.

```powershell
& "$env:ProgramFiles\DexGram VPN\dexgram-vpn.exe" status --json
```

While the service manages a tunnel, `check`, `connect --socks5` and
`connect --foreground` refuse to start. If you have two terminals open,
the CLI checks again after the account prompt. Run `disconnect` before
switching modes.

`service status` checks the Windows service itself. Use `status --json` to
check the VPN. An installed but stopped service makes the VPN status
unavailable when there is no foreground session. Run `service start` as
administrator to resume service control. `service stop` disconnects the
tunnel and stops the service. Neither command changes the saved account.

If the engine fails after connecting, `status --json` reports `unavailable`.
Run `disconnect` to read and acknowledge the error. Check routes and DNS
before reconnecting. A failed shutdown cannot confirm that Windows has
restored the previous network settings.

### Windows foreground mode

Without a service, `connect FR` runs in the foreground. To request this
mode explicitly, use an elevated PowerShell under your regular account.

```powershell
.\dexgram-vpn.exe connect FR --foreground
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

With the desktop package, use
`"/Applications/DexGram VPN.app/Contents/MacOS/dexgram-vpn" connect FR --require-service`
as the installing user. This requires the [delegated PF anchor](native-desktop.md#macos).
The CLI authenticates the local launch daemon before sending the account.
The helper starts idle and owns the tunnel until disconnect.

Without the installed helper, run these commands as the regular user in
one Terminal window. The first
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
4. With the Windows service, close PowerShell after `connect` succeeds.
   In a new regular PowerShell, verify the tunnel and run `disconnect`.
   In foreground mode test both `disconnect` and Ctrl+C in separate
   sessions. Check `status --json`, routes and DNS against the initial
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

To save a login, pass one account line to `login --account-stdin` through a
private pipe. Close the input and drain stdout and stderr separately. After
success, `list --json`, `servers --json`, `check` and `connect` can reuse the
saved number. Each also accepts `--account-stdin` for one operation.
JSON listings never prompt for a number. The OS may require authorization
to access a saved credential. Use `profile --json` for the personal login
and transport preference. With either service, wait for the CLI to exit
and refresh `status --json --json-version 2`. Keep a foreground process
alive for the session. A GUI should remain unprivileged.
Never parse engine logs or read the state files as a GUI API.

## Engine and local state

The bundle includes **TrustTunnel Client 1.3.0-dexgram.3**. The upstream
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
- Each API origin has a separate credential. A custom `DEXGRAM_BACKEND_URL`
  uses a fingerprint of its canonical origin. Run `logout` with that same
  setting to remove a test login. Use only fictitious numbers for local tests.
- Windows uses `%LOCALAPPDATA%\DexGram VPN`. macOS uses
  `~/Library/Application Support/DexGram VPN`. Keep the private `device-id`
  file. Deleting it can consume another device slot. Restore a damaged ID
  from a trusted backup.
- Empty `login-<hash>` markers record custom API fingerprints for removal
  without enumerating other applications' credentials. `accounts.lock`
  serializes changes. Keep this directory until you run `--uninstall`.
  If you edit a marker, `logout` and `--uninstall` still forget the matching
  account and keep the edited file. Move it aside before saving a new
  login for the same API.
- A per-user lock identifies the active foreground process. A separate
  lock protects the bounded public snapshot in `status.json`. Normal
  shutdown clears it. A crash can leave the last public server details on
  disk. The next query ignores and clears an unlocked snapshot.
- A second system tunnel is rejected across users. The engine holds a
  Windows global mutex or a macOS file lock until network teardown.
  `status` and `disconnect` check a live personal session first and otherwise
  contact the installed service.

## Uninstall

For desktop installations, use [Settings → Uninstall DexGram VPN](native-desktop.md#removal).
The Windows desktop uninstaller owns the service and its installed files.
The following commands apply to standalone CLI bundles.

For an **update**, keep your personal login and device ID. On Windows,
disconnect any foreground session first. Run
`.\dexgram-vpn.exe service uninstall` as administrator from the extracted
bundle, then run `service install` from the new one. The first command stops
the managed tunnel and removes the service and its installed copy.

For **full removal**, use the same OS account that installed and used the
VPN. The command stops the session and removes the current user's saved
logins, device ID, snapshots and locks. It removes the recognized files
of the bundle you run it from. It also removes the Windows service when
installed. This is a local operation. It does not cancel the subscription
or revoke the registration at the provider. A future connection may use
another device slot.

On Windows, open PowerShell **as administrator** in the extracted bundle.

```powershell
.\dexgram-vpn.exe --uninstall
```

Windows can keep the running executable open. In that case the CLI moves
it to a unique `.pending` filename and [schedules removal at the next
restart](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw).
You can reinstall at the original path before restarting.
If PowerShell keeps an empty folder open, leave the folder before deleting it.
The shared Wintun driver package stays available to other applications.
If you already deleted the extracted bundle, run the installed CLI instead.

```powershell
& "$env:ProgramFiles\DexGram VPN\dexgram-vpn.exe" --uninstall
```

On macOS, use your **regular user** in the extracted directory.

```sh
./dexgram-vpn --uninstall
```

Both platforms preserve unrelated and modified files, downloaded archives,
other extracted copies and other users' data. Without an inventory the CLI
keeps the executable and its neighboring files. If the OS credential store
is locked, unlock it and retry. A build from source also keeps its build
outputs. Do not combine `--uninstall` with a command or account input.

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
It needs no subscription. The fixture never forwards traffic. On a
native test machine with an unlocked credential store, add `--credentials`
to the Python command to test login, rejection, reuse in a new process and
logout. This creates and removes a test entry for a temporary loopback
origin. The native CI jobs run this check. Add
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
The workflow records the final file hashes after signing. On disposable
GitHub-hosted runners, `tests/native-cleanup.py` installs and removes the
Windows service, checks rollback of a modified package and tests full
removal on both platforms with a running proxy. It uses synthetic accounts
and checks that personal files and edited bundle files survive. Keep this
test off personal machines. The workflow uploads the original test bundles
with their notices and licenses. It separately tests the desktop installers.
Only the [stable release workflow](releasing.md#publish-from-a-tag)
publishes the installers.
