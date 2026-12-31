# DexGram VPN roadmap

**0.1.5 is in development.** The current goal is to verify the [Windows and
macOS bundles](docs/native-cli.md) on native machines. Keep the
[Linux CLI](crates/dexgram-cli/) independent. All three CLIs must use
[dexgram-core](crates/dexgram-core/) and work without a GUI.

| Step | Goal | Status |
|---|---|---|
| 1 | Stabilize `dexgram-core` and adopt Rust 1.88 across the project. | Done |
| 2 | Expose Linux server lists and connection status through [JSON v1](docs/cli-json.md). | Done |
| 3 | Build and test separate Windows and macOS CLIs. | Current focus for 0.1.5 |
| 4 | Build the first Linux GUI with Iced. | Planned |
| 5 | Identify and extract components that multiple clients actually need. | Planned |
| 6 | Develop the Windows service and integrate it with the Iced GUI. | Planned |
| 7 | Implement macOS system integration and bring the Iced GUI to macOS. | Planned |
| 8 | Align commands, JSON responses and user experience across all three platforms. | Planned |

## 0.1.5 checklist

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
- [x] Make `connect` start the system tunnel by default with signed Wintun
      on Windows x64 and kernel-assigned utun on macOS. Keep the local
      proxy available through `connect --socks5`.
- [x] Verify the TUN configuration offline, check the privilege and driver
      preflight, and test the tunnel-bound health request and JSON v1 state.
- [ ] Verify all three artifacts on native runners. Confirm each contains
      the matching CLI, engine and licenses. Check the Windows DLL signature.
- [ ] Run the [SOCKS5 checks](docs/native-cli.md#what-to-verify) on macOS.
- [ ] Run [live system tunnel checks](docs/native-cli.md#system-tunnel) on
      Windows x64, macOS Apple Silicon and macOS Intel. Confirm routing,
      DNS, recovery, Ctrl+C, device reuse, status and cleanup after failure.
- [x] Run the Linux regression suite and Debian package smoke tests.
- [ ] Confirm the full NixOS package build before tagging a release.
      The native bundles remain experimental.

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
