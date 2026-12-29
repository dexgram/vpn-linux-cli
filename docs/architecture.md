# DexGram VPN architecture and roadmap

**0.1.4 is in development.** The Linux CLI now uses a portable Rust core.
Linux is the only supported platform in this workspace.

The proposed Iced GUI would ship separately and delegate VPN operations
to the installed CLI. The Linux client exposes a [versioned JSON contract](cli-json.md)
for `list --json` and `status --json`. The CLI runs independently of the GUI.

## What runs today

The [Cargo workspace](../Cargo.toml) uses edition 2024. Both crates inherit
the minimum Rust version of 1.88. The [rustup configuration](../rust-toolchain.toml)
selects 1.88.0 for development, the release workflow and Podman. The NixOS
package and development shell check the tools supplied by `nixpkgs` against
the workspace minimum. `dexgram-cli` depends on `dexgram-core`. The core
is compiled into the client and needs no separate installation.

| Responsibility | [`dexgram-core`](../crates/dexgram-core/src) | [`dexgram-cli`](../crates/dexgram-cli/src) on Linux |
|---|---|---|
| Account and device | Normalize the 16-digit account number and validate the installation UUID | Read the account, manage profiles and the keyring, generate and persist the device ID |
| DexGram API | Define request paths, JSON, tokens, response checks and errors | Implement `Transport` with Reqwest, configure HTTPS, timeouts and proxies |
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

The [JSON list writer](../crates/dexgram-cli/src/json.rs) selects public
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
- **Packaging** — a new [version tag](releasing.md#publish-from-a-tag)
  triggers the [release workflow](../.github/workflows/release.yml) for
  the Debian package, NixOS source archive and checksums. Branch pushes
  leave releases untouched.

## How a Linux GUI can delegate to the CLI

The GUI handles user input and displays progress. It can reuse the CLI
without extracting a `dexgram-linux` crate or linking to a Rust library.

```text
Linux GUI (proposed, optional package)
    │ launches the installed command
    ▼
dexgram-vpn
    ├── dexgram-core        shared rules, compiled in
    ├── HTTPS transport     requests to the DexGram backend
    ├── trusttunnel_client  external VPN engine
    └── Linux integration   profiles, local control, systemd and firewall
```

| User action | Existing command | What the GUI must account for |
|---|---|---|
| Sign in | `dexgram-vpn login --account-stdin` | Pipe the number privately. Keep it out of arguments, logs and GUI storage. The personal profile defaults to the keyring. |
| Browse servers | `dexgram-vpn list --personal --json` | Use the saved account. Listing servers does not register a device. |
| Connect or switch | `dexgram-vpn connect --personal --city "Silicon Valley"` | A new SOCKS5 connection runs in the foreground. With a saved account, a later command can request a switch. Confirm the resulting state. |
| Inspect or stop | `dexgram-vpn status --json`, `dexgram-vpn disconnect` | Both address the effective Linux user. Read the state and exit code. A stop request can still be in progress. |
| Test traffic | `dexgram-vpn check FR` | Starts a temporary proxy and can register a device. Avoid using it for periodic status updates. |
| Forget the account | `dexgram-vpn logout` | Removes the personal login. The active tunnel, system profile and device ID remain. |

**Personal proxy.** SOCKS5 serves only applications configured to use it.
Launch the CLI with separate arguments, without a shell. Read its output
asynchronously and handle shutdown and child exit. A switch request may
return before the new server connects. Keep reading the foreground
process's output until exit. A failed connection announcement stops
the engine and preserves the traffic block on a protected TUN.

**System VPN.** The [systemd service](systemd.md) can keep TUN running
after the GUI closes. Its root control socket is separate from the
desktop user's socket. A personal `status` query cannot establish whether
the system VPN is connected. Keep the GUI unprivileged and authorize
system operations individually. Never release the firewall automatically
on GUI exit. A stopped tunnel can still have
[blocking rules](firewall.md#recover-after-a-failure).

## Roadmap

1. **Stabilize the portable core.** Continue testing account, catalog and
   session behavior independently of Linux.
2. **Expose server lists and connection state.** The Linux CLI now
   supports [JSON version 1](cli-json.md). The [CLI tests](../crates/dexgram-cli/tests/cli.rs)
   cover the command interface, catalog output and filters. Socket tests
   exercise both status formats.
3. **Ship a separate Linux GUI with Iced.** Check the JSON version at startup.
   Test login, list, connect, switch,
   disconnect and GUI restart with a personal profile. Before exposing
   system TUN controls, define authorization and test service status,
   restart and [firewall recovery](firewall.md).
4. **Identify reusable components.** Extract additional shared code when
   a second client needs it. Keep provider choices behind the DexGram backend.
5. **Develop the Windows service.** Reuse the core and supply native HTTP
   transport, device identity, secure storage, supervision and networking.
6. **Integrate macOS.** Reuse the core with the platform's own storage and
   networking facilities.
7. **Offer a common CLI** across Linux, Windows and macOS. Android remains
   outside this workspace.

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
Native execution and live VPN behavior on those platforms remain unverified.

**Open backend question** — confirm how to interpret HTTP 200 with
`{"success":false}` on API logout before changing session cleanup.
The core currently checks the HTTP result without interpreting the JSON
body. This is separate from the CLI's local `logout` command.
