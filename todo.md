# DexGram VPN roadmap

**0.1.5 is in development.** The current focus is to validate the
[Windows service](docs/native-cli.md#windows-service), both native CLIs
and [full removal](docs/native-cli.md#uninstall). Windows SOCKS5 has passed
a live test. Wintun and utun still need live routing and DNS checks.
Keep the [Linux CLI](crates/dexgram-cli/) independent. All three CLIs use
[dexgram-core](crates/dexgram-core/) and work without a GUI.

| Step | Goal | Status |
|---|---|---|
| 1 | Stabilize `dexgram-core` and adopt Rust 1.88 across the project. | Done |
| 2 | Expose Linux server lists and connection status through [JSON v1](docs/cli-json.md). | Done |
| 3 | Build and test separate Windows and macOS CLIs. | Native validation in progress |
| 4 | Run Wintun in the Windows service and manage it from a regular PowerShell. | Implemented, live validation pending |
| 5 | Build the first Linux GUI with Iced and identify shared components. | Planned |
| 6 | Develop the Windows system kill switch and Iced integration. | Planned |
| 7 | Develop the macOS system kill switch and integrate the VPN with Iced. | Planned |
| 8 | Align commands, JSON responses and user experience across all three platforms. | Planned |

## 0.1.5 handoff (2026-12-31)

**Resume from this checkout after reboot.** A clean rebuild confirmed the
Windows executable survived the crash. The CLI was rebuilt after the fixes
below. For further code changes, follow the project's
[Rust best practices](docs/rust-best-practices.md).

**Next step** — verify the [native workflow](.github/workflows/native-cli.yml)
for the corrected sources, then test the [service](docs/native-cli.md#windows-service)
on Windows x64. Extract the full `dexgram-vpn-windows-x86_64.zip` first.
The local `target/x86_64-pc-windows-gnu/release/dexgram-vpn-windows.exe`
is a standalone test build. See the [remaining checks](#remaining-release-checks).

- **Linux** — with Rust 1.88.0, 288 workspace tests passed in debug and
  288 in release, including six optional socket and engine tests in each run.
  Formatting and strict Clippy passed. The optional
  [kernel firewall test](docs/firewall.md#verify-the-target-host) compiled
  but was not run.
- **Windows** — 70 Rust tests passed under Wine. Service tests used a local
  API and a simulated engine. Live SOCKS5 passed separately. Wintun routing,
  DNS and access from a second Windows account still need a real machine.
- **macOS** — both targets cross-compiled. The local Intel build needed
  `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1`. Native utun tests are still open.
- **Publishing** — leave Git operations to the maintainer. The proposed
  commit command is in the ignored local file `tmp.md`. Before publishing,
  check that all 14 new files are included, covering the nine files in
  [service/](crates/dexgram-cli-windows/src/service/), Windows `uninstall.rs`,
  shared `foreground/{account,uninstall}.rs`, `scripts/native-bundle.py`
  and `tests/native-cleanup.py`.

## 0.1.5 checklist

### Completed

- [x] Add separate [Windows](crates/dexgram-cli-windows/) and
      [macOS](crates/dexgram-cli-macos/) executable packages.
- [x] Reuse the core, HTTPS transport, hidden prompt, `--account-stdin`
      and [JSON v1](docs/cli-json.md). Keep the Linux CLI independent.
- [x] Test `list`, `servers`, filters and JSON without registering a device.
- [x] Persist a per-user device ID and send the generated configuration
      through a private pipe to a [TrustTunnel 1.3.0 build](packaging/trusttunnel/).
- [x] Exercise `check`, `connect`, `status --json`, recovery and `disconnect`
      against [loopback fixtures](tests/native.py).
- [x] Check the modified engine with a local TrustTunnel endpoint on Linux,
      including HTTP/2 traffic, rejected credentials and parent shutdown.
- [x] Prepare [GitHub Actions](.github/workflows/native-cli.yml) to build
      Windows x64, macOS Apple Silicon and macOS Intel test bundles.
- [x] Confirm a live foreground SOCKS5 connection on Windows.
- [x] Add masked `login`, local `logout`, OS credential storage and grouped
      help to both native CLIs. Keep `--account-stdin` for private pipes.
- [x] Install an optional Windows service. Verify traffic before returning
      from `connect`, keep `--foreground` for diagnostics and support
      `status --json` and `disconnect` in the same terminal.
- [x] Add `--uninstall` for the packaged Windows and macOS CLIs. Remove
      the current user's logins and device ID. Preserve user files and
      separate service removal from full removal.
- [x] Exercise Windows service installation and removal under Wine. Verify
      the service with a simulated engine and local API, including startup
      errors, recovery, cancellation and shutdown with an active session.
- [x] Check Windows channel ownership at startup and verify the service
      process before sending an account. Test delayed device storage and
      cancellation before token issuance.
- [x] Test full removal under Wine from both Windows copies, including a
      reinstall before reboot. Exercise both macOS package layouts on
      Linux with a mock credential store and a running proxy.
- [x] Make `connect` start the system tunnel by default with signed Wintun
      on Windows x64 and kernel-assigned utun on macOS. Keep the local
      proxy available through `connect --socks5` and the temporary test
      through `check`. Neither proxy command requires administrator rights.
- [x] Verify the TUN configuration offline, check the privilege and driver
      preflight, and test the tunnel-bound health request and JSON v1 state.
- [x] Cross-compile the Rust CLIs for Windows x64 and both Mac architectures.
      Test the Windows CLI under Wine. Simulate TUN startup, recovery and
      failure handling for both clients on Linux.
- [x] Prevent the Windows service and foreground commands from taking over
      each other's sessions, including while a second terminal waits for
      account input. Test both startup orders under Wine.
- [x] Allow `disconnect` to stop a live foreground session even when
      `status.json` is damaged. Keep reporting `unavailable` for invalid state.
- [x] Preserve worker failures across a new `connect` attempt. Report the
      failure on `disconnect` or `service stop` even if the worker has exited.
- [x] Keep account numbers out of `login` argument errors on all three CLIs.
      Remove saved credentials for custom API endpoints on native `logout`
      and `--uninstall` while preserving edited login markers.
- [x] Run Linux workspace tests in debug and release and verify the
      temporary Debian package with checksum and CLI smoke tests.

### Remaining release checks

- [ ] Verify the [native workflow](.github/workflows/native-cli.yml) artifacts
      contain the matching CLI, TrustTunnel `1.3.0-dexgram.2`,
      `dexgram-bundle.json` and licenses. Confirm the Authenticode signature
      of `wintun.dll` is `Valid` before installing the Windows service.
- [ ] On Windows x64, verify the hosted service and removal tests. Test
      the control pipe's exclusive ownership and access restrictions on
      Windows. Verify a second Windows user cannot control the tunnel.
- [ ] Run `service install` in an elevated PowerShell. Use a regular
      PowerShell under the same account for `connect FR`. Close and reopen
      it and confirm `status --json` reports `connected` with `connection.mode`
      set to `tun`. Verify Wintun routing and DNS, then check that `disconnect`
      restores both. Repeat with elevated `connect FR --foreground`.
- [ ] Reboot Windows with the service installed. Confirm it starts idle
      and waits for an explicit connection request.
- [ ] Test `--uninstall` on both native platforms. Verify credential removal,
      the device ID, edited files, and pending executable cleanup on Windows.
- [ ] On Apple Silicon, run the [SOCKS5 checks](docs/native-cli.md#what-to-verify)
      and test utun as a regular user after `sudo -v`.
- [ ] Complete the [live tunnel checklist](docs/native-cli.md#live-tunnel-checklist)
      for each supported target. Check IPv4, IPv6, DNS, recovery, Ctrl+C,
      device reuse, `status --json` and cleanup after failure.
- [ ] Rebuild the Debian package with `./scripts/build-deb` before sharing it.
      The copy in `target/dist/` predates the latest fixes.
- [ ] Confirm the full NixOS package build before tagging a release. Only
      the package expression has been evaluated so far.

## macOS build targets

The workflow still builds Apple Silicon (`aarch64`) and Intel (`x86_64`).
[Apple identifies Tahoe 26 as the final macOS release for Intel Macs](https://developer.apple.com/videos/play/wwdc2026/102/).

- [ ] Prioritize Apple Silicon for regular builds and live tests. Decide
      whether to offer Intel builds on demand based on user requests and
      access to an Intel Mac for testing.
- [ ] Validate `macos-26` for Apple Silicon and review the Intel job before
      [GitHub starts retiring the macOS 15 runners](https://github.com/actions/runner-images/issues/15456)
      on August 2, 2027. Both `macos-15` and `macos-15-intel` are scheduled
      for removal on November 29, 2027.

## System kill switches

Linux has a [system kill switch and optional lockdown](docs/firewall.md).
Windows and macOS enable [TrustTunnel's internal protection](crates/dexgram-cli-support/src/trusttunnel.rs).
Direct traffic can resume if the engine exits. The native CLIs therefore report
`"killSwitch": false` in [TUN status](docs/cli-json.md#platform-differences).

- [ ] On Windows, implement system traffic blocking in the privileged service.
- [ ] On macOS, evaluate [Network Extension](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
      and [VPN routing rules](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic),
      including `includeAllNetworks`, system exceptions and signing requirements.
      Implement and verify protection that survives a TrustTunnel crash.
- [ ] Test both platforms for IPv4, IPv6 and DNS leaks during startup,
      connection loss, engine or CLI failure, network changes and sleep/wake.
      Keep the block during recovery and restore direct access on deliberate
      disconnect. Report protection as active only when the OS enforces it.

## GUI and CLI synchronization

**The CLI is the GUI's source of truth for connection state.** Bundle the
platform CLI with the GUI and run it without opening a terminal. Keep a
standalone CLI installation available on every platform.

- [ ] On startup, run `dexgram-vpn status --json` for the relevant user or
      service. On Linux, personal and system connections have separate scopes.
- [ ] Check the exit code and JSON version before interpreting the
      [connection state](docs/cli-json.md#connection-status). Treat
      `unavailable` and unreadable responses as unknown. Show a disconnected
      state only when the CLI reports `disconnected`.
- [ ] Refresh status after each action and periodically while the GUI is
      open so changes made from the terminal appear automatically.
- [ ] Test opening and restarting the GUI during an active connection.
      Show the existing tunnel and prevent duplicate connections.
