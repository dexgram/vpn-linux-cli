# Windows and macOS CLI preview

Version 0.1.5 is in development. The Windows and macOS clients run
TrustTunnel as a **foreground SOCKS5 proxy on 127.0.0.1**. Only applications
configured to use this proxy send traffic through it. System traffic, routes,
DNS settings and firewall rules stay under the operating system's control.
There is no system VPN, kill switch, background service or saved login in
this preview.

## Try a test bundle

Download the artifact for your machine from a successful **Native CLI tests**
run in GitHub Actions. Windows x64 uses a ZIP file. macOS uses a tar archive
for Apple Silicon (`aarch64`) or Intel (`x86_64`). These are development
builds without publisher signing or Apple notarization. Verify the source
and workflow run before using a bundle. Extract the entire directory and
keep the CLI and its companion engine together.

Open a terminal in the extracted directory. Start with `status`, which
needs neither a network nor an account. Use an active DexGram account for
the remaining checks. The prompt hides the 16-digit number. Do not put
it on the command line.

### Windows PowerShell

```powershell
.\dexgram-vpn.exe --version
.\trusttunnel_client.exe --version
.\dexgram-vpn.exe status --json
.\dexgram-vpn.exe list
.\dexgram-vpn.exe check FR
.\dexgram-vpn.exe connect FR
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
./dexgram-vpn connect FR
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
3. `connect FR` keeps the proxy running in the foreground. You can also
   use `connect Paris`, `--city "Silicon Valley"` or `--server DOMAIN`.
   A pinned server disables fallback. `--ipv4-only` changes the address
   family used to reach the gateway.
4. Wait for `connected` before using the proxy. The default URI for
   applications that support remote DNS is `socks5h://127.0.0.1:1080`.
   Use `--port 1081` to choose another port. The listener has no local
   authentication. Other applications and users on the same host may
   be able to use it.
5. Interrupt and restore the network. A recovered connection requires
   another successful traffic check. A second `connect` or `check` cannot
   replace a running session. Stop the first one before changing servers.
6. Press Ctrl+C in the first terminal or run `disconnect` in another.
   The latter requests shutdown. Wait for the foreground command to exit,
   then verify that `status --json` returns `disconnected` again.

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
alive for as long as the proxy should run. Never parse engine logs or read
the state files as a GUI API.

## Engine and local state

The bundle includes **TrustTunnel Client 1.3.0-dexgram.1**. The upstream
1.3.0 console client opens a seekable TOML file. The DexGram build adds a
private stdin mode for these platforms. The CLI starts the companion beside
its own executable and checks the protocol before logging in. Use
`--client PATH` only with a trusted, compatible build. The engine receives
the VPN username and password. A stock 1.3.0 binary cannot use this mode.

- The CLI sends a four-byte big-endian size followed by at most 4 MiB of
  TOML to the child. Closing the pipe stops the foreground proxy even if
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
and truncated input. The test also starts the engine, observes the start
of a TLS handshake on loopback and closes the input pipe. The peer sends
no certificate, so this test cannot confirm a live VPN session. Never
install the fixture as a VPN engine.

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
the small console patch. CMake builds the `trusttunnel_client` target with
MSVC on Windows and Clang on macOS. Upstream engine dependencies use
Rust 1.95 in a separate build step. DexGram stays on Rust 1.88.
The test workflow uploads the two executables with their notices and
licenses. It never publishes a release.
