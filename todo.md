# DexGram VPN roadmap

**0.1.5 is in development.** The next Linux check is to verify
[system VPN access on NixOS and Hyprland](#nixos-and-hyprland) after a
fresh login. Native testing covers the [Windows service](docs/native-cli.md#windows-service),
both native CLIs and [full removal](docs/native-cli.md#uninstall).
Windows SOCKS5 has passed a live test. Wintun and utun still need live
routing and DNS checks.
Keep the [Linux CLI](crates/dexgram-cli/) independent. All three CLIs use
[dexgram-core](crates/dexgram-core/) and work without a GUI. The first
[Linux desktop](docs/desktop.md) is available for local testing.

| Step | Goal | Status |
|---|---|---|
| 1 | Stabilize `dexgram-core` and adopt Rust 1.88 across the project. | Done |
| 2 | Expose Linux server lists and connection status through [JSON v1](docs/cli-json.md). | Done |
| 3 | Build and test separate Windows and macOS CLIs. | Native validation in progress |
| 4 | Run Wintun in the Windows service and manage it from a regular PowerShell. | Implemented, live validation pending |
| 5 | Build the first Linux GUI with Iced and identify shared components. | GUI launched on NixOS with Hyprland. Live system control pending. |
| 6 | Develop the Windows system kill switch and Iced integration. | Planned |
| 7 | Develop the macOS system kill switch and integrate the VPN with Iced. | Planned |
| 8 | Align commands, JSON responses and user experience across all three platforms. | In progress. The CLIs share protocol options, JSON v1 by default and opt-in v2 for status and lists. |

## 0.1.5 validation (2027-01-01)

The [completed work](#completed) covers all nine findings from the review
against the project's [Rust best practices](docs/rust-best-practices.md).

| Target | Latest local results |
| --- | --- |
| Linux | 347 workspace tests passed in debug and 347 in release with Rust 1.88.0. Both runs included the seven optional engine and socket tests. The isolated Netfilter test also passed in a disposable VM. |
| Windows x64 | 82 Rust tests passed under Wine. Local API and engine fixtures covered protocol overrides, fallback and terminal input. |
| macOS Intel and Apple Silicon | Rust checks passed and the shared Rust crates compiled for both architectures. The Linux host lacked the Apple SDK needed to link the CLI. |

Formatting and strict Clippy passed for the workspace. Strict Clippy also
passed for Windows x64 and both macOS targets. On loopback, the stock
Linux TrustTunnel 1.3.0 client sent QUIC first and retried over TCP after
a failed probe, including when its internal TCP attempt was denied.

**Next native step** — build fresh [native bundles](.github/workflows/native-cli.yml)
with [TrustTunnel 1.3.0-dexgram.3](packaging/trusttunnel/NOTICE.txt).
A branch push alone leaves the workflow idle. Run it manually or use a
[new alpha or beta tag](docs/releasing.md#publish-from-a-tag) for test
artifacts. Extract the full Windows ZIP before testing the service.
See the [remaining release checks](#remaining-release-checks).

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
- [x] Share [`--protocol auto|http2|http3`](README.md#choose-the-vpn-protocol)
      across Linux, macOS and Windows. In auto mode, retry a failed or
      timed-out initial QUIC probe once over HTTP/2 on the same gateway
      with the same credentials.
- [x] Support a persistent `protocol` choice in personal `config.toml` files
      on all three platforms and in the Linux system service profile.
- [x] Require positive confirmation of forced HTTP/3 on Linux, including
      after recovery. Clear stale transport information and show only a
      confirmed protocol in text status. Preserve JSON v1.
- [x] Check the Linux engine's exit status during shutdown. Stop retries
      on a crash, unexpected signal or failed cleanup.
- [x] Bound Windows and macOS engine I/O even when another process inherits
      a pipe. Report incomplete messages and excess events during shutdown.
      Check late errors before retrying a timed-out probe.
- [x] On Linux, restore the keyring reference if directory synchronization
      fails during logout. Preserve concurrent edits so logout can be retried.
- [x] Report both the original failure and any Windows service cleanup
      errors. Validate the installed bundle inventory before removing the
      service and keep modified files.
- [x] Limit account input to 128 bytes at the prompt and through
      `--account-stdin`. Reject oversized lines in full and restore the
      terminal after a cancelled prompt.
- [x] Make `connect` start the system tunnel by default with signed Wintun
      on Windows x64 and kernel-assigned utun on macOS. Keep the local
      proxy available through `connect --socks5` and the temporary test
      through `check`. Neither proxy command requires administrator rights.
- [x] Verify the TUN configuration offline, check the privilege and driver
      preflight, and test the tunnel-bound health request and JSON v1 state.
- [x] Cross-compile the Windows x64 CLI and check both macOS targets.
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

- [ ] On each platform, check the active protocol with UDP 443 available
      and blocked. Pin the same server for both runs. Check `auto`,
      `http3` and `http2` separately, then verify text status after recovery.
- [ ] Verify the [native workflow](.github/workflows/native-cli.yml) artifacts
      contain the matching CLI, TrustTunnel `1.3.0-dexgram.3`,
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
- [ ] Rebuild the [NixOS package](README.md#try-the-cli-from-a-local-checkout)
      with `nix-build`. Run both [firewall VM tests](docs/firewall.md#verify-the-target-host)
      and repeat the isolated packet test on NixOS.

### Deferred Linux investigation

- [ ] Investigate intermittent Tarsnap `Too many network failures` errors
      with TUN active. Listing archives can fail even without a concurrent
      backup while web traffic still works. Changing the MTU or switching
      to HTTP/3 did not resolve it. The cause remains unknown.

## macOS build targets

The workflow still builds Apple Silicon (`aarch64`) and Intel (`x86_64`).
The December 31 local Intel build needed `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1`.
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

- [x] On Linux, read personal and system status separately on startup.
      Keep the system profile and its credentials private to the service.
- [x] Check the exit code and JSON version before interpreting the
      [connection state](docs/cli-json.md#connection-status). Treat
      `unavailable` and unreadable responses as unknown. Show a disconnected
      state only when the CLI reports `disconnected`.
- [x] Refresh status after each action and periodically while the GUI is
      open so changes made from the terminal appear automatically.
- [x] Test opening and restarting the GUI with a simulated active connection.
      Exercise panel activation, hiding, reconnection, panel loss and exit.
- [x] Run the Debian desktop build under X11 and Wayland. In a disposable
      VM, check systemd socket activation, permissions, local logins, JSON
      reports and a GUI start request against a test unit. Evaluate the
      NixOS module with and without desktop access.
- [x] Start the personal proxy from Iced with a local API and SOCKS5
      fixture. Verify that the user manager keeps it running after GUI
      exit and that a new GUI instance can see and disconnect it.
- [ ] On a Linux test machine, verify the keyring, Polkit login, the
      systemd desktop socket, TUN and personal SOCKS5 with a live account.
      Restart the GUI during a live session and confirm there is one tunnel.
- [ ] Check tray placement and window focus on GNOME and KDE Plasma.
      Verify fallback on a desktop without a notification area.

- [ ] Validate `exit-ip --json` over Wintun and utun on native machines.
      Check recovery, service ownership and rejection of a SOCKS5 session.

### NixOS and Hyprland

- [x] Build and open `dexgram-vpn-gui` on NixOS under Hyprland.
- [x] Diagnose the initial `Permission denied` error. The desktop socket
      was active with owner `root`, group `dexgram-vpn` and mode `0660`.
      The account belonged to the group, but the running desktop session
      still lacked it. Both system queries returned `unavailable`.
- [ ] After a full sign-out and sign-in, run the
      [desktop access checks](README.md#check-desktop-access) without sudo.
      Confirm that the session includes `dexgram-vpn` and that both
      `status --system` and `profile --system` return successfully.
- [x] Run Iced with WGPU and Tiny-Skia under Xvfb. Start the GUI twice
      and verify one window remains. Use a simulated CLI to check country
      selection, translated server groups, exit IP and a protocol change.
- [ ] Compare touchpad scrolling at the same tiled size under Hyprland
      with [both renderers](docs/desktop.md#compare-rendering-on-linux).
      Relaunch while hidden and check window focus and the panel icon.
- [ ] Check `exit-ip --system --json` over a live TUN. Compare the GUI
      after switching countries and forcing HTTP/2, then restore Auto.
- [ ] Select **Settings → Profile → System VPN**. Compare the GUI with
      the CLI for the current connection. If a tunnel is already running,
      reopen the GUI from the panel and verify it still shows the same
      server and confirmed protocol without starting a second tunnel.

The window filled the workspace on Hyprland. Keep the current resizable
420 × 620 window for now. The application ID is `com.dexgram.VPN`.
