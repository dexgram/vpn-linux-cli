# DexGram VPN on the Linux desktop

Run `dexgram-vpn-gui` as your ordinary desktop user. The optional Iced
window controls the same VPN as the CLI. You can open the GUI during an
existing connection, switch between the two profiles and keep using
`dexgram-vpn` in a terminal.

| Profile | What it covers | Who owns the connection |
|---|---|---|
| **VPN système** | Machine-wide TUN routes and DNS | `dexgram-vpn.service` under systemd |
| **Proxy personnel** | Applications configured for the local SOCKS5 proxy | A foreground CLI managed by the user's systemd instance |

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
Use **Compte** to save a number or forget a personal login. The GUI sends
the number through a pipe and clears the entry. It does not keep a copy
in its settings.

## Install the optional desktop package

On a Debian or Ubuntu build machine, build from the full source workspace
with the [package prerequisites](releasing.md). This creates a separate
`+gui1` build of the same package, including the CLI, desktop launcher,
engine and systemd units.

```sh
./scripts/build-deb --with-gui
```

Install the resulting file from `target/dist` with APT. See the
[Debian guide](debian.md) for upgrades and removal. The desktop socket
remains disabled until an administrator grants access.

On NixOS, import the [module](../nixos-module.nix) and list the local
users who should have system access. Replace `alice` with an existing
login. A custom `package` must include the desktop units. To build only
the optional package, use `nix-build --arg withGui true`. For Cargo
development, enter `nix-shell --arg withGui true` before building and
running the programs. This provides the display libraries and keyring tool.

```nix
services.dexgram-vpn = {
  enable = true;
  autoStart = false;
  desktopUsers = [ "alice" ];
};
```

The module provisions the group and socket when `desktopUsers` is nonempty.
Sign out and back in after changes to group membership. Keep the system
account in the service's private file.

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
**Compte → VPN système**. Saving a system account in the GUI requires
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

- **Connexion** shows the selected scope. The GUI checks both scopes when
  it opens. The system service takes priority over an idle personal proxy.
  An existing personal session is shown if the system session is inactive.
  Switching profiles in the GUI never starts a connection.
- **Serveurs** loads the catalog on demand. Search by city, two-letter
  country code or domain. Selecting a server while disconnected prepares
  the next connection. Selecting one during a connection requests a
  switch. The current server comes from the next confirmed status.
- **Réglages** selects the profile, light, dark or desktop appearance and
  the preferred protocol for a subsequent connection. Preferences in the
  window last for this run. An explicit system protocol is saved by the
  service on connection. The actual transport appears only after
  confirmation. Firewall rules can remain after a deliberate disconnect.
- With a StatusNotifierItem host, the panel icon shows the selected scope
  and status in its menu. A green dot means the CLI confirmed a connection
  for that scope. A personal proxy still covers only configured applications.
  Use the **Réduire dans le panneau** button or close the window
  to leave DexGram in the panel. Activate the icon or use **Ouvrir
  DexGram VPN** to reopen the window. **Quitter l’interface** exits the
  GUI and leaves the VPN running.
- The desktop controls icon placement. GNOME may require
  [AppIndicator and KStatusNotifierItem Support](https://extensions.gnome.org/extension/615/appindicator-support/).
  Without a compatible panel, **Réduire la fenêtre** asks the window
  manager to minimize. Use the task switcher to return. Closing the window
  then exits the GUI.
  If the panel disappears while DexGram is hidden, the window reopens.

An unknown state indicates an unreadable or inaccessible status. Check
`systemctl status dexgram-vpn-desktop.socket`, group membership and the
[JSON responses](cli-json.md). The GUI never runs a traffic test or
releases firewall rules as part of a status refresh.
