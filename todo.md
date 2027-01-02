# DexGram VPN roadmap

**Linux is feature complete for 0.1.5.** The [standalone CLI](crates/dexgram-cli/),
systemd service, kill switch and [Iced desktop](docs/desktop.md) are in place.
The desktop works on [NixOS with Hyprland](#nixos-and-hyprland).
The remaining [Linux release checks](#linux-release-checks) cover packaging
and regression testing.

**0.1.5 is still in development.** The next priority is to validate the
[desktop installers, services, filters and removal](docs/native-desktop.md)
on Windows and macOS alongside the standalone CLIs.
Windows SOCKS5 passed a live test.
Wintun and utun still need live routing, DNS and recovery checks.
All three CLIs use [dexgram-core](crates/dexgram-core/) and work without a GUI.

| Step | Goal | Status |
|---|---|---|
| 1 | Stabilize `dexgram-core` and adopt Rust 1.88 across the project. | Done |
| 2 | Expose Linux server lists and connection status through [JSON v1](docs/cli-json.md). | Done |
| 3 | Build and test separate Windows and macOS CLIs. | Native validation in progress |
| 4 | Run Wintun in the Windows service and manage it from a regular PowerShell. | Implemented, live validation pending |
| 5 | Build the Linux Iced desktop with CLI synchronization and a panel icon. | Done |
| 6 | Integrate Iced, WFP and Windows setup. | Alpha implemented, native validation pending |
| 7 | Integrate Iced, launchd, PF and macOS packaging. | Alpha implemented, requires a delegated PF anchor and native validation |
| 8 | Align commands, JSON responses and user experience across all three platforms. | In progress. The CLIs share protocol options, `exit-ip`, JSON v1 by default and opt-in v2 for status and lists. |

## 0.1.5 validation (2027-01-02)

The [completed work](#completed) covers the nine original findings and the
six follow-up fixes from the [Rust review](docs/rust-best-practices.md).

| Target | Latest local results |
| --- | --- |
| Linux | 382 workspace tests passed in debug and 382 in release with Rust 1.88.0, including seven optional engine and socket tests in each run. Xvfb covered preference changes, relaunch and single-instance activation with a simulated CLI. The isolated Netfilter test passed separately in an earlier disposable VM run. |
| Windows x64 | MinGW release builds passed for the CLI and GUI. The GUI passed MSVC Clippy. The local MSVC CLI build lacks the Windows SDK headers. Wine passed 112 Rust tests, a loopback proxy and credential scenario and portable removal. The WFP test failed under Wine with OS error 1764. |
| macOS Intel and Apple Silicon | Rust checks passed for the core, CLI support, CLI and GUI on both targets. The installer inventory was exercised with fixture files. Linking, packaging and native tests require an Apple SDK and Mac. |

Under Wine, Inno Setup built a test installer with a fixture engine.
Setup registered and started the service. An invalid driver caused
rollback. With WFP unavailable, upgrade and removal stopped on cleanup
errors and preserved the installation. These simulations cannot validate
the native firewall, service permissions or a successful desktop upgrade.

The release build, formatting and strict Clippy passed for the workspace.
Earlier strict Clippy checks passed for Windows x64 and both macOS targets.
On loopback, the stock Linux TrustTunnel 1.3.0 client sent QUIC first and
retried over TCP after a failed probe, including when its internal TCP
attempt was denied.

**Next native step** — build fresh [native bundles and installers](.github/workflows/native-cli.yml)
with [TrustTunnel 1.3.0-dexgram.3](packaging/trusttunnel/NOTICE.txt).
A branch push alone leaves the workflow idle. Run it manually or use a
[new alpha or beta tag](docs/releasing.md#publish-from-a-tag) for test
artifacts. Test the portable bundles and desktop installers separately.
See the [remaining release checks](#remaining-release-checks).

## 0.1.5 checklist

### Completed

- [x] Deliver the [Linux desktop](#gui-and-cli-synchronization) with
      personal SOCKS5 and system TUN controls, a panel icon and one GUI
      instance per user and display.
- [x] Make the desktop and CLI the default [Debian build](docs/debian.md#choose-a-package).
      Offer `dexgram-vpn-cli` with `--cli-only`. Prepare both packages
      and their SHA-256 files for stable releases.
- [x] Add [JSON v2](docs/cli-json.md) for confirmed transport and catalog
      errors on all three CLIs. Keep v1 as the default.
- [x] Add [`exit-ip --json`](docs/cli-json.md#exit-ip) on Linux, Windows
      and macOS. Query the exit address only over a confirmed TUN and
      discard the result if the gateway changes.
- [x] Reject a running SOCKS5 proxy when `connect --personal --tun` has
      no destination. Report an error if a completed systemd job leaves
      the connection unconfirmed. Preserve the completed job for inspection.
- [x] Preserve the personal proxy's server and port across protocol changes.
      Keep the preference for the next connection separate from the
      transport reported by the active session.
- [x] Distinguish missing executables from access errors. Display local
      CLI failures for the selected profile and clear each diagnostic
      when its query succeeds.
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
- [x] Share Iced views, translations, profile JSON and tray commands.
      Use the Windows notification area and the macOS menu bar.
- [x] Prepare Windows setup and macOS packages with upgrade and removal
      checks. Include installer checksums in the stable release workflow.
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

#### All platforms

- [ ] On each platform, check the active protocol with UDP 443 available
      and blocked. Pin the same server for both runs. Check `auto`,
      `http3` and `http2` separately, then verify text status after recovery.

#### Windows and macOS

- [ ] Run the [desktop validation checklist](docs/native-desktop.md#validation-before-distribution)
      on disposable hosts. Exercise fresh install, upgrade, GUI startup,
      panel interaction, preferences, cleanup failures and removal.
- [ ] Verify Windows publisher signing and Apple Developer ID signing,
      notarization and stapling before public distribution.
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
- [ ] Validate `exit-ip --json` over Wintun and utun on native machines.
      Check recovery, service ownership and rejection of a SOCKS5 session.

#### Linux release checks

- [ ] Check both Debian packages and their checksums on the release
      candidate. Test installation and switching variants on a disposable host.
- [ ] Rebuild the [NixOS package](README.md#try-the-cli-from-a-local-checkout)
      from the release candidate. Run both [firewall VM tests](docs/firewall.md#verify-the-target-host)
      and repeat the isolated packet test on NixOS.
- [ ] Verify [desktop access](README.md#check-desktop-access) without sudo
      after a fresh login. With a live account, check the keyring, Polkit
      login, systemd socket, TUN and personal SOCKS5. Reopen the GUI from
      the panel and restart it during a session. Confirm that the GUI and
      CLI show the same server and transport and there is only one tunnel.
- [ ] Compare the GUI with `exit-ip --system --json` over a live TUN after
      switching countries and forcing HTTP/2, then restore Auto.
- [ ] Check tray placement and window focus on GNOME and KDE Plasma.
      Verify fallback on a desktop without a notification area.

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
Managed [Windows and macOS tunnels](docs/native-desktop.md#system-tunnels)
use service-owned filters in addition to TrustTunnel's internal protection.
Foreground TUN retains `"killSwitch": false` in
[TUN status](docs/cli-json.md#platform-differences).

- [x] Implement WFP transactions in the Windows service and a dedicated
      PF anchor in the macOS daemon. Require an administrator to prepare
      the anchor. Keep blocking during managed gateway changes.
- [ ] On macOS, evaluate [Network Extension](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
      and [VPN routing rules](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic),
      including `includeAllNetworks`, system exceptions and signing requirements.
      Compare against the limitations of the experimental PF implementation.
- [ ] Test both platforms for IPv4, IPv6 and DNS leaks during startup,
      connection loss, engine or CLI failure, network changes and sleep/wake.
      Keep the block during recovery and restore direct access on deliberate
      disconnect. Report protection as active only when the OS enforces it.

## GUI and CLI synchronization

The shared desktop runs the CLI without opening a terminal. Each platform
retains its standalone CLI as the source of truth for connection state.
Windows and macOS still need native end-to-end validation.

- [x] On Linux, read personal and system status separately on startup.
      Keep the system profile and its credentials private to the service.
- [x] Check the exit code and JSON version before interpreting the
      [connection state](docs/cli-json.md#connection-status). Treat
      `unavailable` and unreadable responses as unknown. Show a disconnected
      state only when the CLI reports `disconnected`.
- [x] Refresh status after each action and periodically while the GUI is
      open so changes made from the terminal appear automatically.
- [x] Show the confirmed HTTP/2 or HTTP/3 transport, including in Auto
      mode. Allow protocol changes from the connection page and wait for
      a confirmed stop before restarting a personal proxy.
- [x] Show the system tunnel's exit IP below the connection state. Allow
      manual refresh and discard stale replies after a switch or recovery.
- [x] Group servers by country with flags, localized search and expandable
      lists. Show totals for countries and servers. Select a country for
      the least loaded eligible server or choose a specific gateway.
- [x] Follow the system language and theme by default. Offer English,
      French, Spanish and German with an English fallback. Save only
      manual overrides and remove preferences on return to system defaults.
- [x] Test opening and restarting the GUI with a simulated active connection.
      Exercise panel activation, hiding, reconnection, panel loss and exit.
- [x] Run the Debian desktop build under X11 and Wayland. In a disposable
      VM, check systemd socket activation, permissions, local logins, JSON
      reports and a GUI start request against a test unit. Evaluate the
      NixOS module with and without desktop access.
- [x] Start the personal proxy from Iced with a local API and SOCKS5
      fixture. Verify that the user manager keeps it running after GUI
      exit and that a new GUI instance can see and disconnect it.
- [x] Run Iced with WGPU and Tiny-Skia under Xvfb. Start the GUI twice
      and verify one window remains. Use a simulated CLI to check country
      selection, translated server groups, exit IP and a protocol change.
- [x] Verify the release GUI under Xvfb with a simulated CLI. Selecting
      HTTP/2 for the next connection left HTTP/3 visible on the active
      proxy. After a confirmed stop, the restart command specified the
      same server and port 1081. Restoring CLI permissions cleared the
      error on retry.

### NixOS and Hyprland

- [x] Build and open `dexgram-vpn-gui` on NixOS under Hyprland.
- [x] Improve touchpad scrolling in the server list and confirm smoother
      scrolling on Hyprland.
- [x] Diagnose the initial `Permission denied` error. The desktop socket
      was active with owner `root`, group `dexgram-vpn` and mode `0660`.
      The account belonged to the group, but the running desktop session
      still lacked it. Document the [desktop access checks](README.md#check-desktop-access)
      to run without sudo after a full sign-out and sign-in.
- [x] Explain the Windows and macOS compatibility checks in the Nix build
      log. The package installs Linux binaries only.
- [x] Fix the intermittent single-instance test failure during parallel
      builds. Keep the socket check enabled.

Keep the resizable 420 × 620 window and application ID `com.dexgram.VPN`.
If scrolling slows down again, [compare both renderers](docs/desktop.md#compare-rendering-on-linux)
at the same tiled size under Hyprland.
