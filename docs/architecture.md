# DexGram VPN architecture and roadmap

**0.1.5 is in development.** The Linux CLI is independent. The
[Windows and macOS CLIs](native-cli.md) support foreground SOCKS5 and
experimental system tunnel sessions. The Windows service and macOS
launch daemon own managed tunnels after the invoking CLI exits.
All three use the portable Rust core and a [versioned JSON contract](cli-json.md)
for `list --json` and `status --json`.

The [Iced desktop](desktop.md) uses the matching CLI on each platform.
Linux has independent personal and system status sources. Windows and
macOS expose one session and a personal account. Only a successful
JSON snapshot can confirm the current connection. An unreadable reply
leaves the affected scope in an unknown state. Each CLI works on its own.

## What runs today

The [Cargo workspace](../Cargo.toml) uses edition 2024. All crates inherit
the minimum Rust version of 1.88. The [rustup configuration](../rust-toolchain.toml)
selects 1.88.0 for development, the release workflow and Podman. The NixOS
package and development shell check the tools supplied by `nixpkgs` against
the workspace minimum. The core is compiled into each client and needs
no separate installation.

The internal [`dexgram-cli-support` library](../crates/dexgram-cli-support/src)
provides the Reqwest transport, destination arguments, account input,
catalog output, status model and TrustTunnel TOML schema. Its optional
`foreground` feature is used by the two new clients. Linux keeps its own
supervisor, storage, service, network and control code.

All three clients share the [transport choice](../crates/dexgram-cli-support/src/trusttunnel.rs).
Automatic selection starts with HTTP/3 and permits one HTTP/2 retry on the
same gateway after a failed initial probe or a probe timeout. A forced
transport disables this retry. Both attempts use the same VPN credentials
and verify the server certificate. The private status includes the active
transport for human-readable output. Public JSON v1 omits it. Version 2
includes the protocol once confirmed and removes it during recovery.

Personal connections resolve the command-line option first, then the
`protocol` key of the user's `config.toml`, then automatic selection.
On Linux the unprivileged helper reads the caller's profile under sudo.
A preferences-only profile works without a saved account. On Windows and
macOS the private file accepts only the transport preference. Both native
services receive the validated choice with the destination.

### Linux client

| Responsibility | [`dexgram-core`](../crates/dexgram-core/src) | [`dexgram-cli`](../crates/dexgram-cli/src) on Linux |
|---|---|---|
| Account and device | Normalize the 16-digit account number and validate the installation UUID | Read the account, manage profiles and the keyring, generate and persist the device ID |
| DexGram API | Define request paths, JSON, tokens, response checks and errors | Use the shared HTTPS transport and pin addresses for protected TUN |
| Destinations | Validate filters, sort by load, check plan eligibility and select a gateway and possible alternate | Parse arguments, display servers and coordinate switches |
| Connection | Manage the API session, request VPN credentials and interpret `/health` | Configure and supervise TrustTunnel, handle retries, cancellation and diagnostics |
| Host networking | Supply gateway addresses | Manage TUN and SOCKS5 settings, DNS, routes, nftables, kill switch, lockdown and exclusions |
| Local control | Validate catalog snapshots without credentials | Manage systemd, signals, Unix sockets and permissions |

The Linux package builds the [`dexgram_vpn` library](../crates/dexgram-cli/src/lib.rs)
and two commands, **`dexgram-vpn`** and the experimental
**[`dexgram-vpn-exclude`](../crates/dexgram-cli/src/bin/dexgram-vpn-exclude.rs)**
launcher. The external **`trusttunnel_client`** engine carries VPN traffic.
The CLI passes its configuration in a sealed memory file.

### What happens on `dexgram-vpn connect Paris`

1. The [CLI](../crates/dexgram-cli/src/cli.rs) interprets the destination.
   The [core](../crates/dexgram-core/src/catalog.rs) validates its syntax.
   A running connection can check a switch against its cached catalog.
2. For a new connection, the [Linux client](../crates/dexgram-cli/src/lib.rs)
   prepares a validated `ServerFilter` before login. Protected TUN enables
   the firewall before authentication. Personal SOCKS5 leaves it alone.
3. The [session](../crates/dexgram-core/src/api.rs) fetches the catalog.
   Only after a match does Linux load the device ID. The core requests
   credentials, applies the subscription rules and selects the least
   loaded eligible server. It requests API logout before the engine starts.
4. Linux starts [TrustTunnel](../crates/dexgram-cli/src/tunnel.rs) and
   reports its state. SOCKS5 and `check` can try one eligible alternate in
   the same country after a failed gateway probe. TUN and a pinned domain
   never use that fallback.
5. A complete engine record starts a connection. A SOCKS5 traffic check
   applies only to the uninterrupted connection on which it began. After
   recovery, the client repeats the anonymous `/health` request without
   requesting another device token. Protected TUN checks its interface
   and firewall again. DNS warnings remain separate from readiness.

### Linux supervision and storage

The foreground process keeps one control socket across destination
changes. Pending requests stay queued until the next worker can verify
the peer. The CLI never replays a switch or a disconnect. Short replies
have a 2,048-byte budget. If a location would leave too little room for
the mode and DNS warnings, `status` omits the city and keeps the country
and full domain. The catalog and the actual selection remain intact.

A verified switch stops the current engine and keeps the kill switch in
place. If the control worker accepts a `disconnect` during shutdown, the
foreground process discards the queued destination. It joins the worker
before deciding whether to start another connection.

The [connection tracker](../crates/dexgram-cli/src/status.rs) consumes
engine events. Text status, JSON status and the foreground switch check
use the same state. A supervision failure makes the snapshot unavailable
before engine and firewall cleanup can block. The
[control socket](../crates/dexgram-cli/src/control.rs)
keeps `S` for text and accepts `J` for a structured snapshot. Both requests
are one byte and require a matching Linux user ID. Older processes can
reject `J` without reading a payload. The CLI reports this as `unavailable`
with reason `legacy`. It never infers state from terminal messages.

The [JSON list writer](../crates/dexgram-cli-support/src/json.rs) selects public
fields from the same ordered and filtered catalog as the table. The
service's internal catalog format and the portable core stay unchanged.

Personal profile writes use an advisory directory lock. The client
releases it for keyring prompts and compares the original bytes again
before publishing a replacement or using a retrieved account. Logout
removes the reference under the lock before clearing the key. If that
fails, it tries to restore the reference without replacing a newer file.
Editors that ignore the lock can still race the final filesystem operation.

The [Linux helper runner](../crates/dexgram-cli/src/helper.rs) drains
piped output with byte limits and a deadline. Disconnect cancels a
pending switch lookup, including its unprivileged helper under sudo.
The [engine supervisor](../crates/dexgram-cli/src/tunnel.rs) handles
TrustTunnel separately so it can restore routes and DNS on shutdown.
After the engine exits, the supervisor drains its closed log pipes.
If another writer keeps a pipe open, it reports the failure and continues
firewall cleanup. Incomplete diagnostics cannot trigger a gateway retry.

### Windows and macOS supervision

The [Windows](../crates/dexgram-cli-windows/src/main.rs) and
[macOS](../crates/dexgram-cli-macos/src/main.rs) executables choose their
own state directories, interrupt handlers and child process options. Both
use the [native supervisor](../crates/dexgram-cli-support/src/foreground).
It verifies the engine's mode-specific greeting before contacting the
backend. Catalog requests use neither the engine nor a device ID.

The [native login commands](../crates/dexgram-cli-support/src/foreground/account.rs)
verify an account and close the API session before saving the number.
The host provides a local Windows Credential Manager entry or a macOS user
Keychain entry. A custom API gets a separate entry using the same origin
fingerprint as Linux. Only a missing entry allows a prompt, and JSON listings
never prompt for a number. A private pipe takes priority over saved logins.
Local `logout` deletes just the current origin's credential.

The [engine patch](../packaging/trusttunnel/dexgram-stdin.patch) adds
a length-prefixed TOML input and state events to TrustTunnel Client 1.3.0.
The core closes its login session before the supervisor sends credentials.
The managed engine accepts only a concrete HTTP/3 or HTTP/2 transport.
It reports a failed initial QUIC probe to the supervisor. The supervisor
waits for shutdown and cleanup before starting the HTTP/2 attempt.

- `check` and `connect --socks5` reserve a loopback port. A fresh, anonymous
  `/health` request uses SOCKS5 with remote name resolution. Only a failed
  initial gateway probe may select one eligible alternate.
- `connect` defaults to TUN and accepts `--tun` explicitly. It uses the
  bundled engine and the built-in API.
  The [engine preflight](../packaging/trusttunnel/dexgram_tun.h) requires
  elevated rights and holds a machine-wide lock through teardown. Windows
  verifies and holds the [Wintun DLL](../crates/dexgram-cli-windows/src/wintun.rs)
  open before launching the engine. In portable macOS mode the engine runs under
  `sudo -n`. The kernel selects an available utun number. The engine
  checks the lock file's device and inode after acquiring the lock and
  again before removing it during shutdown.
- The engine accepts only the [managed TUN configuration](../packaging/trusttunnel/dexgram_stdin.h).
  TrustTunnel configures the interface, excludes the gateway addresses,
  installs routes and requests system DNS. Its gateway callback can precede
  listener setup. The CLI waits for both events and then binds an anonymous
  HTTPS health request to the tunnel IPv4 address, also binding the interface
  by name on macOS. A recovery requires a fresh check. Setup and verification
  errors stop the session. TUN keeps the same server across transport
  attempts. Only managed TUN sessions install system filters.

Closing stdin requests normal shutdown. The supervisor waits for the
engine to release the network resources before clearing the session. It
reports cleanup errors if the child stalls or exits unsuccessfully.

The per-user session lock is held for the life of a foreground check or connection.
A second short lock serializes snapshot updates, queries and stop requests.
Readers check ownership before interpreting a snapshot. A stop request
wins over a later status update. An abandoned file cannot establish that a
VPN is connected. See [storage and testing](native-cli.md#engine-and-local-state).

### Windows service

The [Windows CLI](../crates/dexgram-cli-windows/src/service) also implements
the `DexGramVPN` service entry point. Installation copies the distribution
to a fresh Program Files directory. The Service Control Manager launches
the installed executable as LocalSystem. The service starts idle at boot.
It accepts a single Wintun connection. The CLI continues to own the
personal login, installation ID and foreground SOCKS5 operations.

The service creates a [local named pipe](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
with an explicit access list for the service and the installing user's SID.
The first pipe instance requests [exclusive creation](https://learn.microsoft.com/en-us/windows/desktop/api/winbase/nf-winbase-createnamedpipea).
Before reporting readiness, the service opens the local channel anonymously
and verifies that both ends of this connection belong to its own process.
The client disables impersonation and checks the pipe server's process ID
against the running service before sending a request. The channel accepts
bounded messages for status, disconnect and connect. A connect request
supplies validated selection fields, the IPv4 and transport preferences and a separate
16-digit account message. No caller path, API origin, TOML or executable
is accepted. The service uses the built-in HTTPS transport and requests the
personal installation ID only after matching the catalog.

One worker owns the engine. The control loop remains available for status
and stop while the worker waits on the network. The CLI acknowledges the
verified connection before the service keeps the tunnel independently.
The worker publishes recovery and verification through the same JSON v1
snapshot as the foreground clients. Service stop and shutdown signal the
worker and wait for engine cleanup.

### macOS launch daemon

The [launch daemon](../crates/dexgram-cli-macos/src/service.rs) runs the
root-owned helper from `/Library/PrivilegedHelperTools/com.dexgram.VPN`.
The package records the UID of the console login. The helper checks the
executable, its companion engine, directory and owner record before use.
The socket under `/var/run` has mode 0600 and belongs to that user.
The daemon uses `nix` for socket ownership and peer credential checks
on macOS. Both endpoints call `getpeereid`. The CLI requires a root peer and the
daemon requires the installation owner. Bounded length-prefixed frames
adapt the byte stream to the same messages as the Windows pipe.

### Managed tunnel protection

The [controller](../crates/dexgram-cli-support/src/foreground/service)
owns one supervisor, its public status and any cleanup error. A regular
client never supplies a command, firewall rule or path. The CLI and
service both compare a replacement request with the verified server.
The successor resolves the API before stopping and joining the previous
worker. The old worker retires its exceptions without releasing the block.
The service refuses stale requests. A client requiring protection checks
the verified TUN and kill switch before acknowledging the handoff.

The [supervisor](../crates/dexgram-cli-support/src/foreground/tunnel.rs)
resolves the built-in API and pins those addresses for authentication.
It installs a restricted bootstrap policy, replaces the API exceptions
with gateway addresses, then permits the verified interface for the
bound health check. It reads back the installed policy before publishing
a connected snapshot and checks it again during supervision. The
[Windows implementation](../crates/dexgram-cli-windows/src/service/firewall.rs)
uses the `wfp` crate for transactions and enumeration of static Windows
Filtering Platform objects in a dedicated sublayer. The experimental
[macOS implementation](../crates/dexgram-cli-macos/src/firewall.rs)
uses an administrator-delegated PF anchor. See
[limitations and recovery](native-desktop.md#system-tunnels).

On failure the worker attempts to leave only the loopback exception.
The controller releases filters after a clean, requested shutdown.
A failed listener, failed cleanup or filters found at service startup
produce an error requiring an explicit disconnect. A service restart
never silently declares an abandoned session connected.

### Native removal

The [native uninstaller](../crates/dexgram-cli-support/src/foreground/uninstall.rs)
stops the session before removing the current user's credentials, device
ID and state. A separate account lock serializes changes to saved logins.
An empty file indexes each custom API by its origin hash so the CLI can
remove its own credentials without enumerating the user's keychain.

The [bundle inventory](../scripts/native-bundle.py) contains SHA-256 hashes
of the packaged files. The CLI accepts only a fixed set of filenames for
its platform and keeps modified files. The inventory cannot establish the
identity of the publisher. On Windows, service removal and full removal
are separate operations. Only full removal clears the user's data.
See the [uninstall guide](native-cli.md#uninstall) for the exact scope.

## Work completed

- **[0.1.3](releases/v0.1.3.md)** — the [Rust review](reviews/0.1.3.md)
  improved regression tests, profile updates and firewall cleanup.
  `connect` accepts `FR`, `Paris`, `Silicon Valley` with or without quotes,
  and exact server domains. Use `--city LA` for two-letter city names.
  [Application exclusions](firewall.md#application-exclusions) require
  a protected TUN and Linux `net_cls`.
- **[0.1.4](releases/v0.1.4.md)** — the workspace split preserves command
  names, profiles and systemd units. The Linux client rejects
  malformed destinations before authentication or firewall changes.
  The core reuses the validated filter during provisioning.
  [Standalone tests](../crates/dexgram-core/tests/session.rs) cover JSON
  fields, bearer tokens, server selection and session cleanup.
- **Packaging** — a new [stable tag](releasing.md#publish-from-a-tag)
  triggers the [release workflow](../.github/workflows/release.yml) for
  both Debian variants, the NixOS source archive, three desktop installers
  and their checksums. Preview tags produce test artifacts only.

## Shared Iced desktop

The [Iced crate](../crates/dexgram-gui/src) owns the window, notification
area and presentation state. It reuses portable account and domain validation
from the core. The operating system, profiles, API and engine stay behind
the CLI. See [desktop setup](desktop.md) and the [JSON contract](cli-json.md).

The Windows and macOS builds use a sibling CLI and one status poll.
System VPN requires the installed service. The personal proxy stays in
a foreground CLI with private null streams. The desktop waits for a
confirmed stop before reusing its port. A protected TUN switch is a
single service request. The GUI never requests a foreground TUN.

Iced provides the OS theme and theme change notifications. `sys-locale`
reads the preferred languages at startup. Explicit overrides use the
workspace TOML format and `tempfile` for atomic replacement. The two
native desktops use `fs2` for the same file lock as the CLI remover and
`tray-icon` for event-loop menu integration. Windows also uses `winsafe`
to check the process token, locate Program Files and request UAC for
removal. These platform integrations keep raw OS calls out of the GUI.

Linux keeps its two control paths.

```text
dexgram-vpn-gui (desktop user)
    ├── StatusNotifierItem on the user's D-Bus session
    └── dexgram-vpn (ordinary CLI processes)
          ├── personal control socket / user systemd instance
          └── /run/dexgram-vpn-desktop.sock (optional, root:dexgram-vpn 0660)
                └── one systemd worker per accepted connection
                      ├── private root control socket and service profile
                      ├── systemctl → dexgram-vpn.service
                      └── read-only firewall and lockdown queries
```

### Window and command lifecycle

| Module | Responsibility |
|---|---|
| [app](../crates/dexgram-gui/src/app.rs) | Iced messages, selected scope, page, pending operation and refresh scheduling |
| [view](../crates/dexgram-gui/src/view.rs) | Localized controls, light and dark palettes, data and warning presentation |
| [model](../crates/dexgram-gui/src/model.rs) | Check CLI versions, document shape, typed states and catalog rows |
| [cli](../crates/dexgram-gui/src/cli.rs) | Resolve executables, pass separate arguments and private stdin, bound child output and wait for exit |
| [tray](../crates/dexgram-gui/src/tray.rs) | Shared window lifecycle, Linux StatusNotifierItem or native menu created on the event loop |
| [directory](../crates/dexgram-gui/src/directory.rs) | Country groups, localized sorting and filtered indices into the CLI catalog |
| [language](../crates/dexgram-gui/src/language.rs) | Typed strings and display names for the window and tray |
| [instance](../crates/dexgram-gui/src/instance.rs) | Same-UID activation on a per-display Linux abstract socket |
| [native_instance](../crates/dexgram-gui/src/native_instance.rs) | One Windows or macOS desktop per user, with a locked file and a bounded show request |
| [preferences](../crates/dexgram-gui/src/preferences.rs) | Private atomic storage for explicit appearance and language overrides |
| [uninstall](../crates/dexgram-gui/src/uninstall.rs) | Hand off to the installed Windows or macOS remover after confirmation |

Iced runs one status poll per source at a time. The two Linux scopes
refresh independently. Both native modes share one status source.
The desktop checks the exit code and the
requested JSON version. An action initiates a refresh. Its completion alone
cannot establish that the engine connected, stopped or changed gateways.
The desktop discards replies from a previous login or superseded action.
It requests the server catalog on demand and never uses `check` as a
status probe.

An independent `exit-ip` command checks the confirmed TUN before and
after its anonymous HTTPS request. The desktop socket carries only the
existing status requests for this check. A new gateway or connection
transition invalidates an outstanding result. An IP address is never
evidence that a tunnel is up.

On Linux the personal SOCKS5 client runs under `systemd-run --user`. Its standard
streams point to null devices, so closing the window cannot break a CLI
announcement or terminate the proxy. The GUI observes startup and the
eventual command exit. A personal switch uses the current foreground
client's control socket. Only applications configured to use SOCKS5 are
covered.

### System delegation

The explicit `--system` commands keep the desktop unprivileged.
[Desktop requests](../crates/dexgram-cli/src/desktop.rs) use a separate
socket. The existing per-user control protocol retains its same-UID check.
The desktop client verifies a root peer. The systemd socket checks group
membership and hands each accepted connection to a fresh root worker.
The worker checks the endpoint, its owner and mode, obtains the caller UID
from the kernel and requires an active local login for changes.

A bounded request describes one allowed operation. The worker validates
selections again and uses the CLI's existing routines for systemd jobs,
rollback and safe JSON projection. It returns CLI output followed by one
byte indicating success, command failure or a missing local login. The
client reports the command result. A completed error reply does not put
the systemd worker into a failed state. A truncated reply is an error.
The worker cannot accept an arbitrary command, account, profile path, engine, API
origin, DNS or firewall override through the socket.

System login is a separate, explicit administrator operation through
`pkexec` and an installed CLI. The GUI never elevates a build-tree binary.
The number travels over a pipe. Neither profile metadata nor the catalog
returns a credential. Exiting the GUI leaves the service and firewall
alone. A stopped tunnel can still have [blocking rules](firewall.md#recover-after-a-failure).

## Roadmap

Track the detailed checklist in [todo.md](../todo.md). All three CLIs
share the portable core, JSON v1 and opt-in v2 for lists and status.
Test the [standalone native bundles](native-cli.md) on Windows and
both Mac architectures alongside the Linux desktop validation.

Verify each service, protected switches and native removal on live
machines. Exercise the Iced desktop on Linux hosts with real display
servers and systemd. Complete Windows publisher signing and Apple
Developer ID distribution. Evaluate Apple's supported Network Extension
architecture before treating macOS protection as production-ready.

## Where to resume

Read [Rust best practices](rust-best-practices.md) before changing code.
Start with `cargo test --locked -p dexgram-core` for shared rules or
`cargo test --locked -p dexgram-cli --test cli` for command behavior.
Follow the [workspace checks](rust-best-practices.md#checks) before release.

The Rust 1.88.0 migration passed 172 tests by default and 176 including
the four optional socket and engine tests, in both debug and release builds.
Strict Clippy passed. The separate `netns-test` firewall test passed in
an isolated Linux VM.

During the 0.1.4 review, a local API simulation confirmed that 12 invalid
requests caused zero login attempts after the fix, down from 12. All 13
simulated `list` and `connect` scenarios retained their previous behavior.

The core compiled for [five Windows and macOS targets](rust-best-practices.md#additional-checks).
Test the [native CLI packages](native-cli.md#build-and-test-from-source)
on their respective runners. Native execution and live VPN behavior require
separate verification. The local API and test SOCKS5 peer use no account
or public VPN endpoint.

**Open backend question** — confirm how to interpret HTTP 200 with
`{"success":false}` on API logout before changing session cleanup.
The core currently checks the HTTP result without interpreting the JSON
body. This is separate from the CLI's local `logout` command.
