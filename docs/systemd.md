# Run dexgram-vpn as a system service

The service connects without a desktop session, terminal or keyring. It runs
as root, reads `/etc/dexgram-vpn/config.toml` and keeps its device ID in
`/var/lib/dexgram-vpn/device-id`. The personal profile managed by `login` and
`logout` is independent.

**Use a local console for the first TUN connection.** It changes system routes
and DNS and can disconnect SSH. A foreground TUN connection and the system
service share the root control socket. Stop the foreground connection first.

## 1. Create the private configuration

Run the following from the source directory. The example is copied only if
the destination is missing.

```sh
sudo install -d -m 0700 -o root -g root /etc/dexgram-vpn
if ! sudo test -e /etc/dexgram-vpn/config.toml; then
    sudo install -m 0600 -o root -g root examples/config.toml.example /etc/dexgram-vpn/config.toml
fi
sudoedit /etc/dexgram-vpn/config.toml
```

Replace the placeholder with your own **16-digit account number**. Keep the
quotes to preserve leading zeros. The file contains a plain-text credential.
Keep it out of Git, `configuration.nix`, `environment.etc.*.text` and the Nix
store. Do not copy your personal keyring profile into this file.

```toml
account_id = "REPLACE_WITH_16_DIGITS"
mode = "tun"
country = "FR"
```

| Key | Meaning |
| --- | --- |
| `account_id` | Required. Your DexGram account number as a string. |
| `mode` | Required. `"tun"` for system routing or `"socks"` for a loopback proxy. |
| `country` | Optional two-letter country code. |
| `city` | Optional exact city name from `dexgram-vpn list`. |
| `server` | Optional exact server domain from the catalog. Pins the selected host. |
| `port` | SOCKS mode only. Defaults to `1080` on `127.0.0.1`. |
| `ipv4_only` | Optional boolean. Defaults to `false`. Only affects the connection to the server. |

Without filters the service chooses the least loaded eligible server. The
service uses the built-in API. It rejects custom API destinations and unknown
keys. No API URL, VPN password or session token belongs in this file.

Check file permissions and syntax before starting the service. This command
does not authenticate, register a device, start the engine or change the network.

```sh
nix-build
sudo ./result/bin/dexgram-vpn service --check-config
```

The same command works with a different binary path. Add `--config FILE` to
validate an alternate private file. The file and its immediate parent must
belong to the effective user. Use a regular file with mode `0600` and a
directory with mode `0700`. Symlinks and hard-linked files are rejected.

## 2. Choose the device identity

By default, the service creates its own device ID once on its first VPN
connection and reuses it across reboots. This can add one device to the
DexGram dashboard.

To reuse your existing CLI device on the **same machine**, run this once as
the original user before the first service connection. The commands leave
an existing system ID untouched. Skip this step if you want separate devices.

```sh
device="${XDG_STATE_HOME:-$HOME/.local/state}/dexgram-vpn/device-id"
sudo install -d -m 0700 -o root -g root /var/lib/dexgram-vpn
if test -f "$device" && ! sudo test -e /var/lib/dexgram-vpn/device-id; then
    sudo install -m 0600 -o root -g root "$device" /var/lib/dexgram-vpn/device-id
fi
```

Keep the system device file when upgrading. The service refuses to overwrite
an invalid or insecure device ID.

## 3. Install on NixOS

The [NixOS module](../nixos-module.nix) installs the CLI, the pinned engine
and the [systemd unit](../systemd/dexgram-vpn.service). Keep the checkout in a
trusted, stable location. With the source at `/etc/nixos/dexgram-vpn`, merge
the following settings into `/etc/nixos/configuration.nix`. Add the module
to your existing `imports` list if you already have one.

```nix
{
  imports = [ ./dexgram-vpn/nixos-module.nix ];

  services.dexgram-vpn = {
    enable = true;
    autoStart = false;
  };
}
```

```sh
sudo nixos-rebuild switch
sudo dexgram-vpn service --check-config
sudo systemctl start dexgram-vpn
sudo dexgram-vpn status
```

Once the connection works, set `services.dexgram-vpn.autoStart = true;`
and run `sudo nixos-rebuild switch` again to start at boot. The default is
`true`. The manual first start above gives you a chance to check the network.

## Alternative installation on a conventional systemd host

These are source installation steps for testing. Distribution packages will
follow. You need the Rust build tools, `iproute2`, `curl`, `tar` and
`sha256sum`. Use a trusted checkout. Build and download as an ordinary user.

```sh
cargo build --locked --release
./scripts/fetch-engine
sudo install -Dm755 target/release/dexgram-vpn /usr/local/bin/dexgram-vpn
sudo install -Dm755 target/libexec/dexgram-vpn/trusttunnel_client /usr/local/libexec/dexgram-vpn/trusttunnel_client
sudo install -Dm644 LICENSE /usr/local/share/licenses/dexgram-vpn/LICENSE
sudo install -Dm644 target/libexec/dexgram-vpn/LICENSE /usr/local/share/licenses/trusttunnel-client/LICENSE
sudo install -Dm644 systemd/dexgram-vpn.service /etc/systemd/system/dexgram-vpn.service
sudo systemctl daemon-reload
sudo /usr/local/bin/dexgram-vpn service --check-config
sudo systemctl start dexgram-vpn
```

Run `sudo systemctl enable dexgram-vpn` to start at boot after a successful
test. On NixOS, use the module's `autoStart` option instead.

## 4. Operate the service

```sh
sudo systemctl status dexgram-vpn
sudo dexgram-vpn status
sudo journalctl -u dexgram-vpn -b -n 50 --no-pager
sudo systemctl stop dexgram-vpn
```

After editing the configuration, check it and restart the service.

```sh
sudo dexgram-vpn service --check-config
sudo systemctl restart dexgram-vpn
```

- The unit waits for `network-online.target`. It reports readiness to systemd
  after TrustTunnel confirms a connection. SOCKS mode additionally requires
  a successful `/health` check through the proxy.
- `systemctl stop` asks the supervisor to shut down the engine gracefully.
  In TUN mode this gives TrustTunnel time to restore routes and DNS.
- On failure systemd waits 30 seconds between attempts. Five starts in five
  minutes trigger rate limiting. After fixing the problem, run
  `sudo systemctl reset-failed dexgram-vpn` and start it again.
- Missing, invalid or insecure configuration exits with status `78` and
  prevents automatic retries. Check the directory and file permissions.
- Stopping the service leaves the account file and device ID in place.
  Personal `logout` never removes system credentials.
