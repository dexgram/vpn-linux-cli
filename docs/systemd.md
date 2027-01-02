# Run dexgram-vpn as a system service

The service connects without a desktop session, terminal or keyring. It runs
as root, reads `/etc/dexgram-vpn/config.toml` and keeps its device ID in
`/var/lib/dexgram-vpn/device-id`. For a first installation, follow the
[NixOS instructions](../README.md#install-the-system-vpn-on-nixos),
[Debian package guide](debian.md) or the
[source installation for other systemd hosts](#alternative-installation-on-a-conventional-systemd-host).

To manage this service from Iced or an unprivileged CLI, follow the
[desktop access instructions](desktop.md#system-vpn-access). The optional
`dexgram-vpn-desktop.socket` grants a dedicated group status and catalog
access. Starting, changing or stopping the VPN also requires an active
local login. The service can operate with the desktop socket disabled.

**Use a local console for the first TUN connection.** It changes system routes
and DNS and can disconnect SSH. A foreground TUN connection and the system
service share the root control socket. Stop the foreground connection first.

## 1. Create the private configuration

After installing the CLI, run this from your normal account and enter the
16-digit number at the hidden prompt.

```sh
sudo dexgram-vpn login --system
```

The CLI checks your account with DexGram, closes the API session and saves
the number in `/etc/dexgram-vpn/config.toml`. It creates a private directory
(`0700`) and file (`0600`) owned by root. The running service, routes, DNS
and firewall stay unchanged. New profiles use TUN, the system kill switch and
automatic server selection. To select a country, add `--country FR`.

Run `login --system` again only to change accounts, then restart the
service to apply the new account. Existing settings and comments are
preserved. Use [`connect`](#change-the-destination) to switch locations.

`dexgram-vpn login` and `dexgram-vpn login --file` manage the personal
profile in `~/.config/dexgram-vpn/config.toml`, even when invoked via `sudo`.
They have a different file format. Only `login --system` sets up the service.

### Customize the profile

Use `sudoedit /etc/dexgram-vpn/config.toml` to adjust the settings below.
The [example](../examples/config.toml.example) shows a French exit location.
Keep the quotes around the account number to preserve leading zeros. The
file contains a plain-text credential. Keep it out of Git, `configuration.nix`,
`environment.etc.*.text` and the Nix store.

```toml
account_id = "REPLACE_WITH_16_DIGITS"
mode = "tun"
country = "FR"
protocol = "auto"

[killswitch]
enabled = true
lockdown = false
allow_lan = true

[dns]
upstreams = []
```

| Key | Meaning |
| --- | --- |
| `account_id` | Required. Your DexGram account number as a string. |
| `mode` | Required. `"tun"` for system routing or `"socks"` for a loopback proxy. |
| `country` | Optional two-letter country code. |
| `city` | Optional exact city name from `dexgram-vpn list`. |
| `server` | Optional exact server domain from the catalog. Pins the selected host. |
| `port` | SOCKS mode only. Defaults to `1080` on `127.0.0.1`. |
| `ipv4_only` | Use IPv4 for gateway selection and the protected API bootstrap. |
| `protocol` | Defaults to `"auto"`. Try HTTP/3 (QUIC) first and retry an unreachable gateway over HTTP/2 (TCP). Set `"http3"` or `"http2"` to require one transport. |
| `killswitch.enabled` | Require system nftables protection before TUN login. Defaults to `true`. |
| `killswitch.lockdown` | Keep blocking after deliberate disconnect. Defaults to `false`. A saved CLI override takes precedence. |
| `killswitch.allow_lan` | Allow local private and link-local networks outside TUN. Defaults to `true`. |
| `dns.upstreams` | Up to eight TrustTunnel upstreams such as `["tls://dns.adguard-dns.com"]`. Empty keeps engine defaults. |

Omit both `[killswitch]` and `[dns]` sections for SOCKS mode. Keep all
top-level keys above these sections. Read the [firewall and DNS guide](firewall.md)
before enabling lockdown or testing on a remote machine.

Without filters the service chooses the least loaded eligible server. The
service uses the built-in API. It rejects custom API destinations and unknown
keys. No API URL, VPN password or session token belongs in this file.

Check file permissions and syntax before starting the service.
`service --check-config` runs offline without starting the VPN.
The separate firewall check is only needed for a protected TUN. Skip it in
SOCKS mode throughout this guide.

```sh
sudo dexgram-vpn service --check-config
sudo dexgram-vpn firewall check
```

The same command works with a different binary path. Add `--config FILE` to
validate an alternate private file. The file and its immediate parent must
belong to the effective user. Use a regular file with mode `0600` and a
directory with mode `0700`. Symlinks and hard-linked files are rejected.

## 2. Reuse an existing device

`login --system` keeps an existing `/var/lib/dexgram-vpn/device-id`. If
that file is missing, `sudo` lets the CLI look for the calling user's
`~/.local/state/dexgram-vpn/device-id` and copy it once. A helper reads the
file with that user's privileges. For a custom state directory, run
`sudo --preserve-env=XDG_STATE_HOME dexgram-vpn login --system`.

If neither ID exists, the first service connection creates a persistent
system ID. A direct root login skips personal ID lookup. Signing in never
registers a device or creates a personal ID.

Keep the system device file when upgrading. The service refuses to overwrite
an invalid or insecure device ID.

## 3. Install on NixOS

Use the [pinned module](../README.md#install-the-system-vpn-on-nixos)
or [follow stable releases](../README.md#follow-stable-releases-on-nixos).
It installs the [early firewall unit](../systemd/dexgram-vpn-early.service)
and the [connection unit](../systemd/dexgram-vpn.service).

The [NixOS example](../README.md#configure-the-service) includes
`desktopUsers = [ "alice" ];` inside `services.dexgram-vpn`. Replace
`alice` with a trusted local login to build the GUI and grant control
of the system VPN. Omit the option for the CLI alone.

For automatic TUN DNS, set `services.resolved.enable = true;` alongside
`services.dexgram-vpn`. The module orders the VPN after the resolver when
enabled. If you enable it with a VPN already running, restart the VPN once
so TrustTunnel can register `dexgram0` with the resolver. A SOCKS-only
profile does not change system DNS. See [DNS recovery on NixOS](troubleshooting.md#recover-dns-on-nixos).

If the first start failed with `78/CONFIG` because the profile was missing,
check `dexgram-vpn login --help`. If `--system` is available, sign in and
restart the service without rebuilding.

```sh
sudo dexgram-vpn login --system &&
sudo dexgram-vpn service --check-config &&
sudo dexgram-vpn firewall check &&
sudo systemctl restart dexgram-vpn &&
sudo dexgram-vpn status
```

To test a newer CLI with an existing system profile, run `nix-build` in a
trusted checkout, then `sudo ./result/bin/dexgram-vpn connect AT`. The
installed unit still runs the version selected in your NixOS configuration
until you rebuild with an updated revision or release.

## Alternative installation on a conventional systemd host

These are source installation steps for testing. If you use the
[Debian package](debian.md), skip this section. Otherwise, you need
the Rust build tools, `iproute2`, `curl`, `tar` and
`sha256sum`. Protected TUN also needs `nft` with JSON support, the Netfilter
kernel modules and `/dev/net/tun`. TrustTunnel uses `resolvectl` for system
DNS. Use a trusted checkout. Build and download as an ordinary user.

```sh
cargo build --locked --release -p dexgram-cli
./scripts/fetch-engine
sudo install -Dm755 target/release/dexgram-vpn /usr/local/bin/dexgram-vpn
sudo install -Dm755 target/release/dexgram-vpn-exclude /usr/local/bin/dexgram-vpn-exclude
sudo install -Dm755 target/libexec/dexgram-vpn/trusttunnel_client /usr/local/libexec/dexgram-vpn/trusttunnel_client
sudo install -Dm644 LICENSE /usr/local/share/licenses/dexgram-vpn/LICENSE
sudo install -Dm644 target/libexec/dexgram-vpn/LICENSE /usr/local/share/licenses/trusttunnel-client/LICENSE
sudo install -Dm644 systemd/dexgram-vpn.service /etc/systemd/system/dexgram-vpn.service
sudo install -Dm644 systemd/dexgram-vpn-early.service /etc/systemd/system/dexgram-vpn-early.service
sudo systemctl daemon-reload
sudo /usr/local/bin/dexgram-vpn login --system
sudo /usr/local/bin/dexgram-vpn service --check-config
sudo /usr/local/bin/dexgram-vpn firewall check
sudo systemctl start dexgram-vpn
```

Run `sudo systemctl enable dexgram-vpn` to start at boot after a successful
test. On NixOS, use the module's `autoStart` option instead.

## 4. Operate the service

### Change the destination

When `/etc/dexgram-vpn/config.toml` exists, `sudo dexgram-vpn connect`
starts the service with that profile. If it is already running, the command
shows its status. Use `sudo dexgram-vpn connect --system` to get an error
if the system profile is missing. This avoids falling back to a personal login.

After systemd completes the job, `connect` asks the running VPN to confirm
the connection. If that check fails, the command returns an error and
leaves the completed job in place. Run `sudo dexgram-vpn status` before
retrying.

```sh
sudo dexgram-vpn list AT
sudo dexgram-vpn connect AT
sudo dexgram-vpn status
```

For a specific city or server, choose one of the following commands.
Replace `CITY_NAME` or `SERVER_DOMAIN` with a value from the list.

```sh
sudo dexgram-vpn connect --country AT --city "CITY_NAME"
sudo dexgram-vpn connect --server SERVER_DOMAIN
```

The service keeps the full server list from its last connection in memory.
`sudo dexgram-vpn list` shows that snapshot, including the loads at the time
of connection. `connect` checks the new destination against it before
restarting. This step requires no DNS lookup or API access through the
current VPN. An unknown destination leaves the active connection untouched.

The CLI saves the new location filters together and restarts the service.
The service signs in, fetches fresh loads and checks your plan again during
startup. Reconnecting can briefly interrupt traffic. The account, device
ID, mode, DNS and firewall settings stay the same. If startup fails after
a change, the CLI restores the previous profile and tries to restart a
previously active service. Check `sudo dexgram-vpn status` before relying
on the connection.

When testing a newer CLI against an older installed service that cannot
share a server list, `connect` prints a warning and defers the destination
check to startup. A typo can interrupt the connection in this case. Update
the installed service too for local checks and offline access to `list`.

Use [`connect --protocol`](../README.md#choose-the-vpn-protocol)
to restart with a different transport. Without a destination, the service
keeps its existing filters. Changing destinations without `--protocol`
preserves the saved transport. Run `sudo dexgram-vpn connect --system --protocol auto`
to reset a saved choice. A successful retry over TCP leaves the profile in
automatic mode for the next startup. Older services reject the `protocol` key.
Remove that top-level key before downgrading to a version without this option.

When editing the file directly, put `protocol = "http2"` or
`protocol = "http3"` before the first section header. Use
`sudo dexgram-vpn service --check-config` and restart the service for
the change to take effect.

### Inspect or stop the service

```sh
sudo systemctl status dexgram-vpn
sudo dexgram-vpn status
sudo dexgram-vpn firewall status
sudo journalctl -u dexgram-vpn-early -u dexgram-vpn -b -n 50 --no-pager
sudo systemctl stop dexgram-vpn
```

After editing the configuration, check it and restart the service.

```sh
sudo dexgram-vpn service --check-config
sudo systemctl restart dexgram-vpn
```

- The main unit requires `dexgram-vpn-early.service`. At boot the early unit
  runs before `network-pre.target`, blocking direct Internet access for a
  protected TUN or a saved lockdown preference. Other networking services
  must honor that ordering. If the early unit fails, the main service cannot
  start. That failure alone cannot prevent other services from going online.
- The connection unit waits for `network-online.target`. It reports readiness
  after TrustTunnel confirms a connection and the firewall accepts the TUN
  identity. Check DNS separately. SOCKS mode requires a successful `/health`
  check through the proxy.
- `systemctl stop` asks the supervisor to shut down the engine gracefully.
  In TUN mode this gives TrustTunnel time to restore routes and DNS. A
  restart uses [`RestartKillSignal=SIGUSR1`](https://man7.org/linux/man-pages/man5/systemd.kill.5.html)
  to preserve blocking until the next connection.
  Stopping with lockdown on leaves the machine blocked.
- On failure systemd waits 30 seconds between attempts. Outages can last
  longer than the two-minute rate-limit window. Five rapid starts in that
  window can trigger rate limiting. After fixing the problem, run
  `sudo systemctl reset-failed dexgram-vpn` and start it again.
- Missing, invalid or insecure configuration exits with status `78`.
  Persistent API account and device rejections exit with status `77`.
  Both prevent automatic retries. Check the journal, permissions and
  subscription before restarting. An HTTP error from the anonymous
  `/health` request leaves the service eligible for normal retries.
- Stopping the service leaves the account file and device ID in place.
  Personal `logout` never removes system credentials.
