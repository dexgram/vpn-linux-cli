# DexGram VPN desktop

Linux, Windows and macOS share the Iced interface. See the
[native desktop guide](native-desktop.md) for Windows and macOS installers,
system tunnel requirements, service recovery and removal. The installation
instructions below cover Linux.

## Language and appearance

The first launch uses **System** for both settings. On startup, the GUI
selects the first supported language in the OS preference list. Regional
variants such as `fr-CA` select French. English is the fallback. The window
follows light and dark theme changes while open. Restart the interface
after changing the system language.

Only an explicit language or appearance is written to `gui.toml`. Select
**System** again to remove that override. Resetting both removes the file.
The Linux location is `$XDG_CONFIG_HOME/dexgram-vpn/gui.toml`, defaulting
to `~/.config/dexgram-vpn/gui.toml`. Keep the directory private (0700) and
the file owner-only (0600). No login or VPN configuration belongs here.
If saving fails, the GUI warns that the choice applies to this run.

## Linux desktop

Run `dexgram-vpn-gui` as your ordinary desktop user. The optional Iced
window controls the same VPN as the CLI. You can open the GUI during an
existing connection, switch between the two profiles and keep using
`dexgram-vpn` in a terminal.

| Profile | What it covers | Who owns the connection |
|---|---|---|
| **System VPN** | Machine-wide TUN routes and DNS | `dexgram-vpn.service` under systemd |
| **Personal proxy** | Applications configured for the local SOCKS5 proxy | A foreground CLI managed by the user's systemd instance |

## Run from the workspace

Use Rust 1.88 or newer, a Wayland or X11 desktop, systemd and the
[TrustTunnel client](../README.md#try-the-cli-from-a-local-checkout).

```sh
cargo build --locked --release -p dexgram-cli -p dexgram-gui
./target/release/dexgram-vpn-gui
```

The GUI checks for the CLI alongside its executable and then in the system
installation. Install matching CLI and service versions for system access.
The ordinary Cargo build and CLI package do not require Iced.

New personal connections use `systemd-run --user` with systemd 254 or later.
Personal login through the GUI uses `secret-tool` and an unlocked Secret
Service keyring. It also recognizes an existing personal file profile.
Use **Account** to save a number or forget a personal login. The GUI sends
the number through a pipe and clears the entry. It does not keep a copy
in its settings.

## Install the desktop package

On a Debian or Ubuntu build machine, build from the full source workspace
with the [package prerequisites](releasing.md). The default `dexgram-vpn`
package includes the Iced GUI, CLI, launcher, panel icon, TrustTunnel
engine and systemd units.

```sh
./scripts/build-deb
```

Install the resulting file from `target/dist` with APT. The alternative
`dexgram-vpn-cli` package omits the desktop. See the [Debian guide](debian.md)
for switching packages, upgrades and removal. The desktop socket remains
disabled until an administrator grants access.

On NixOS, [import the module](../README.md#install-the-system-vpn-on-nixos)
and list the trusted local users who should have system access. Replace
`alice` with your Linux login. If the service is already enabled, add
`desktopUsers` inside the existing block.

```nix
services.dexgram-vpn = {
  enable = true;
  autoStart = false;
  desktopUsers = [ "alice" ];
};
```

A nonempty `desktopUsers` list automatically selects `withGui = true` for
the default package, installs the GUI alongside the CLI, adds the listed
users to the `dexgram-vpn` group and enables the socket. Omit the list for
a CLI-only installation. If you supply a custom `package`, build it with
`withGui = true` to include the desktop units.

Run `sudo nixos-rebuild switch` and sign out and back in after changes to
group membership. Keep the system account in the service's private file.
For a local package build, use `nix-build --arg withGui true`. For Cargo
development, `nix-shell --arg withGui true` provides the display libraries
and keyring tool.

## System VPN access

The service can run without the GUI. A separate socket grants access to
the desktop. **Only authorize trusted users.** All programs running under
an authorized account can read the system connection, profile metadata,
server catalog and firewall state. An active local login also permits
starting, switching and stopping the VPN for everyone on the machine.
A system destination or protocol change persists in the service profile.
The socket cannot sign in, replace credentials, choose an executable,
set DNS, disable protection, release firewall rules or change lockdown.

For a conventional source installation, follow the
[systemd installation guide](systemd.md#alternative-installation-on-a-conventional-systemd-host)
first. Install the two extra units below if you use `/usr/local/bin`.
The Debian desktop package and the NixOS module already provide them.

```sh
sudo install -m 0644 systemd/dexgram-vpn-desktop.socket /etc/systemd/system/
sudo install -m 0644 systemd/dexgram-vpn-desktop@.service /etc/systemd/system/
sudo systemctl daemon-reload
```

On Debian and other conventional systemd hosts, create a dedicated system
group if needed. Verify any existing membership before enabling the socket.
Run these commands from the account you intend to authorize.

```sh
getent group dexgram-vpn || sudo groupadd --system dexgram-vpn
sudo usermod -aG dexgram-vpn "$USER"
sudo systemctl enable --now dexgram-vpn-desktop.socket
```

Sign out and back in. Check access from an ordinary terminal.

```sh
dexgram-vpn profile --system --json
dexgram-vpn status --system --json --json-version 2
dexgram-vpn firewall status --json
dexgram-vpn lockdown-mode get --json
```

If the account is missing, use `sudo dexgram-vpn login --system` or
**Account → System VPN**. Saving a system account in the GUI requires
`pkexec`, an installed CLI and a graphical Polkit agent. Only that explicit
login requests administrator authorization. The service stores the number
in plain text under `/etc/dexgram-vpn/config.toml` (root only, mode 0600).
A configured profile indicates saved settings. It cannot confirm a valid
subscription. Use `mode = "tun"` for the system connection button.

Both login methods preserve an existing system device ID. If this is the
first system login and you already use a personal device ID, run
`sudo dexgram-vpn login --system` to [reuse that device](systemd.md#2-reuse-an-existing-device).
Polkit login does not import an ID from the personal home directory.

**Test the first TUN connection at a local console.** It changes routes
and DNS and can interrupt SSH. The root status can also describe an
existing root foreground client. Stop such a client from its own terminal
before managing the system service.

To revoke access immediately on a conventional host, use
`sudo systemctl disable --now dexgram-vpn-desktop.socket` and remove the
user from the group. Existing requests may still finish. This leaves the
VPN service and the [firewall](firewall.md) in place.

## Window and panel

- **Connection** shows the selected scope. The GUI checks both scopes when
  it opens. The system service takes priority over an idle personal proxy.
  An existing personal session is shown if the system session is inactive.
  Switching profiles in the GUI never starts a connection.
- The **Exit IP** below Connected comes from a separate anonymous request
  to `https://checkip.dexgram.app/ip` through a confirmed system tunnel.
  Click the address to refresh it. The endpoint sees the VPN exit address.
  An unavailable result leaves the connection state unchanged.
- Click **Protocol** on the Connection page to choose Auto, HTTP/2 or HTTP/3.
  A change reconnects an active VPN. The system service saves the choice
  and retains its destination filters, which can select a different gateway.
  A personal proxy restarts on the same server and port once the CLI
  confirms it has stopped. The connection page shows the transport in use
  even in Auto mode. For a personal proxy, the CLI cannot confirm whether
  Auto selected that transport, so all three choices remain available.
- **Servers** shows total countries and servers above the search field.
  Totals cover the entire loaded catalog, including collapsed groups. Click the country to connect
  to the least loaded eligible server, or use **+** to choose an exact
  server. Both actions start a connection or switch an active one.
  Search by localized country, code, original or translated city, or domain.
  Flags are bundled locally. Unknown names retain the catalog spelling.
- **Settings** selects the system language, English, French, Spanish or German for the
  window and tray, profile, appearance and protocol for the next connection.
  Choosing a protocol here leaves the active connection unchanged.
  The selected profile and next protocol are session choices. Firewall rules can remain after
  a deliberate disconnect.
- Launching the application again on the same display requests that the
  existing window reopen or gain focus. The compositor controls focus.
- With a StatusNotifierItem host, the panel icon shows the selected scope
  and status in its menu. A green dot means the CLI confirmed a connection
  for that scope. A personal proxy still covers only configured applications.
  Use the **Hide in tray** button or close the window
  to leave DexGram in the panel. Activate the icon or use **Open
  DexGram VPN** to reopen the window. **Quit interface** exits the
  GUI and leaves the VPN running.
- The desktop controls icon placement. GNOME may require
  [AppIndicator and KStatusNotifierItem Support](https://extensions.gnome.org/extension/615/appindicator-support/).
  Without a compatible panel, **Minimize window** asks the window
  manager to minimize. Use the task switcher to return. Closing the window
  then exits the GUI.
  If the panel disappears while DexGram is hidden, the window reopens.

An unknown state indicates an unreadable or inaccessible status. The GUI
reports local CLI errors for the selected profile and clears them when
the corresponding query succeeds. For system access problems, check
`systemctl status dexgram-vpn-desktop.socket`, group membership and the
[JSON responses](cli-json.md). The CLI status command never sends
a network probe. The GUI requests the exit address separately when the
system connection becomes visible. It never releases firewall rules.

### Compare rendering on Linux

Iced tries WGPU first and falls back to Tiny-Skia. To compare scrolling
at the same window size, quit the interface between runs. This leaves the
VPN running. A forced backend can fail if it is unavailable.

```sh
ICED_BACKEND=wgpu dexgram-vpn-gui
ICED_BACKEND=tiny-skia dexgram-vpn-gui
```

The desktop includes flag-icons 7.3.2 and Unicode CLDR country labels.
See the [flag license](../crates/dexgram-gui/assets/flag-icons-LICENSE)
and [Unicode license](../crates/dexgram-gui/assets/Unicode-LICENSE).
