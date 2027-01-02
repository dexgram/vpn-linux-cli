# Windows and macOS desktop alpha

DexGram VPN 0.1.5 uses the [same Iced interface](desktop.md) on all
three platforms. The Windows and macOS installers are for testing on
disposable machines with local console access. The VPN changes routing,
DNS and traffic filtering for all users. Do not rely on this alpha to
protect sensitive traffic.

## Install

Get the artifact for your machine from a successful
[native workflow](../.github/workflows/native-cli.yml). Check the run,
source revision and SHA-256 file before opening the installer. A checksum
detects corruption. It cannot establish the identity of the publisher.
The current workflow has no Windows publisher certificate or Apple
Developer ID signing credentials. The Mac binaries use ad hoc signatures.
Keep OS security checks enabled.

| Target | Artifact | Installer |
|---|---|---|
| Windows x64 | `desktop-windows-x86_64` | `dexgram-vpn-0.1.5-windows-x86_64-setup.exe` |
| macOS Apple Silicon | `desktop-macos-aarch64` | `dexgram-vpn-0.1.5-macos-aarch64.pkg` |
| macOS Intel | `desktop-macos-x86_64` | `dexgram-vpn-0.1.5-macos-x86_64.pkg` |

On Windows, use the same account for setup and UAC approval. Remove an
existing [portable service](native-cli.md#uninstall) before installing
the desktop. Setup installs under Program Files, registers `DexGramVPN`
and creates a Start menu entry. On macOS, install on the startup disk
while logged in at the console. The package installs
`/Applications/DexGram VPN.app` and a root-owned launch daemon.
The owner of the installation controls the system VPN.

Run the GUI as your ordinary login user. The service starts idle. Save an
account under **Account** and select **System VPN** or **Personal proxy**
in Settings. Only applications configured for the proxy use SOCKS5.
Disconnect before changing modes. The notification area or menu bar
provides status, open, connect or disconnect, and quit. Quitting the
interface leaves an established session running. A second launch requests
the existing window.

The desktop [follows OS language and appearance](desktop.md#language-and-appearance).
Manual overrides use `gui.toml` in `%LOCALAPPDATA%\DexGram VPN` on Windows
or `~/Library/Application Support/DexGram VPN` on macOS. The CLI keeps
saved numbers in Windows Credential Manager or the login Keychain.

## System tunnels

The desktop uses `connect --tun --require-service`. A missing or
unreachable service prevents startup. Only the portable CLI offers
foreground TUN without service protection. See the
[CLI guide](native-cli.md#system-tunnel) for command examples.

Both managed implementations require a verified gateway, interface,
bound HTTPS health check and a readback of the installed filters before
reporting a protected connection. The initial DNS lookup of the built-in
API precedes filter installation. Authentication allows direct HTTPS to
the resolved API addresses. The service then changes the exceptions to
the selected gateway on TCP and UDP port 443 and the tunnel interface.
It checks the filter state periodically. The checks cannot prove that
every packet took the intended path. There is no boot-time lockdown.

Changing gateways or protocols uses `--replace-server CURRENT_DOMAIN`.
The service checks that the previous protected gateway is still current.
It waits for the old engine to stop while keeping a blocking policy.
If the switch fails, inspect the service status before retrying.

### Windows

The service uses [Windows Filtering Platform](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)
for IPv4 and IPv6 outbound connections and transport traffic. It limits
new direct connections to the installed CLI during login or the bundled
engine during tunnelling. One transaction replaces the rules in the
DexGram sublayer. [Static objects](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)
can survive a process crash. They do not provide protection through a
restart of the filtering engine or Windows.

### macOS

**A fresh installation can use SOCKS5. Managed TUN requires administrator
preparation.** The alpha requires enabled PF and a dedicated, initially
empty `com.dexgram.VPN` anchor. The first filter rule must delegate to
that anchor with `quick`. The helper accepts the following form in
`pfctl -sr`, with or without the `out` direction.

```text
anchor "com.dexgram.VPN" out quick all
```

Review the host policy with the administrator. The installer never enables
PF, rewrites the main ruleset, flushes the state table or removes the
administrator's delegation. The helper refuses an unrecognized anchor.
The alpha limits direct exceptions to root-owned sockets. Existing PF
states, skipped interfaces, other rules and OS updates can affect
enforcement. [Apple cautions against depending on PF as an API](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api).
Evaluate [Network Extension](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
and its signing requirements before production use.

## Recovery

If a worker fails, the service can retain a traffic block. Check the
interface, routes and DNS from the local console. Restart an unavailable
service before using the recovery control. **Settings → Disconnect and
release VPN filters** permits direct traffic again. The CLI equivalent
is `disconnect`. It can report the original error even after releasing
the filters. Check `status --json` and confirm the host network state.
If the service still reports `unavailable`, investigate the error and
retry. Do not flush the host firewall or delete service files to recover.

## Removal

For an update, quit the GUI, disconnect and run the matching installer
again as the original owner. Upgrades retain account and presentation
settings. For removal, choose **Settings → Uninstall DexGram VPN** and
confirm the native prompt. On Windows, Installed apps invokes the same
remover. On macOS, if the GUI cannot open, the installing user can launch
the installed remover from Terminal.

```sh
/usr/bin/osascript /Library/PrivilegedHelperTools/com.dexgram.VPN/uninstall.applescript
```

Allow access to the credential store. The remover stops the VPN, clears
the current user's saved DexGram logins for the built-in and indexed
custom origins, removes the device ID, runtime files and generated GUI
preferences, and removes the service and installed files. A failed check
can leave work pending. Correct the reported problem and retry before
deleting any files manually.

Removal preserves other users' data, edited settings, manually created
`config.toml`, unrelated files, downloaded archives, portable copies,
shared drivers and administrator-managed rules. It cannot erase OS logs,
backups or remote account records. It does not cancel the subscription.

## Build the installers

The [native workflow](../.github/workflows/native-cli.yml) is the build
recipe. It uses Rust 1.88.0 for DexGram and a separate toolchain for
TrustTunnel. Build a complete [native CLI bundle](native-cli.md#build-and-test-from-source)
first. Keep the verified CLI, engine, notices and platform files together.
Use Python 3.11 or later for the packaging tools. Run from the repository
root on the matching platform.

### Windows x64

Use the MSVC Rust target and Inno Setup 7.1.1. The workflow checks both
the compiler download digest and its Authenticode signature. Review
[Inno Setup licensing](https://jrsoftware.org/isinfo.php) before distribution.
The verified bundle directory must be `dexgram-vpn-windows-x86_64`.

```powershell
cargo build --locked --release -p dexgram-gui
cargo run --locked --release -p dexgram-gui --example export-icons -- windows
ISCC.exe /DVersion=0.1.5 packaging/windows/desktop.iss
```

Windows publisher signing is pending. Sign and verify the CLI, engine and
GUI before making the CLI inventory. Preserve the original signed Wintun
DLL. Configure an [Inno Setup sign tool](https://jrsoftware.org/inno-setup/documentation/topic_setup_signtool.htm)
named `dexgram` and pass `/DSignDesktop` to ISCC to sign setup, its
temporary copies and the uninstaller. Verify Authenticode before
calculating the checksum.

### Mac builds

Use a matching Mac with Xcode command line tools. Build the CLI and
TrustTunnel with the same deployment target as the desktop. Provide
`dexgram-vpn-macos-aarch64` for Apple Silicon or
`dexgram-vpn-macos-x86_64` for Intel. Use the corresponding architecture
as the first script argument.

```sh
export MACOSX_DEPLOYMENT_TARGET=12.0
cargo build --locked --release -p dexgram-gui
cargo run --locked --release -p dexgram-gui --example export-icons -- macos
./scripts/build-macos aarch64 0.1.5
```

For a signed build, set `APPLE_APPLICATION_IDENTITY` and
`APPLE_INSTALLER_IDENTITY` to installed Developer ID identities. Set
`APPLE_NOTARY_PROFILE` to a previously configured Keychain profile for
`notarytool`. The script verifies code signatures, submits the package
when configured and staples and validates the ticket. Keep signing keys
and credentials out of the repository.

## Validation before distribution

Both builds write to `target/installers/`. The hosted workflow tests
installation, an in-place upgrade and removal before recording SHA-256.
The native CLI tests use synthetic credentials and local fixtures.
Windows checks the blocking, HTTPS and gateway filters in an explicitly
aborted WFP transaction. The macOS parser test uses `pfctl -n` without
installing rules. The workflow never opens a real VPN connection or
activates test blocking rules. Confirm the following separately on each
target.

1. Inspect the package, publisher and service owner. Verify a different
   OS user cannot control the tunnel. Confirm the GUI runs without
   elevation and detects OS preferences. Test both renderers where
   available, a second launch, tray activation, hide, show and quit.
2. Confirm the service starts idle. Compare the CLI and GUI after login,
   a terminal-started session, server changes, protocol changes, switching
   modes, and relaunch. Check the credential store and the lack of
   secrets in logs, arguments and public JSON.
3. Follow the [live tunnel checklist](native-cli.md#live-tunnel-checklist)
   in a disposable VM. Observe direct and tunneled IPv4, IPv6, DNS and
   pre-existing connections from an independent capture point. Test the
   bootstrap interval, replacement, route changes, link loss, sleep,
   worker and service crashes, recovery, deliberate stop and reboot.
4. Verify upgrades preserve the login. Test cancellation, denied access,
   a locked credential store, a modified file and a second installation
   after removal. Confirm no owned filters, helper jobs or saved logins
   remain and unrelated files and other users' data are intact.
