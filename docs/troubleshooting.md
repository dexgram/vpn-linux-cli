# Troubleshooting

Start with `dexgram-vpn check FR`. It uses a temporary SOCKS5 proxy on a
free loopback port and does not require root.

## Read the connection stages

1. **Connecting** means the client selected a server from the catalog.
2. **TrustTunnel confirmed the connection** means the engine reached the
   endpoint. A listening SOCKS port alone does not confirm this.
3. **Check passed** means DexGram returned the expected response to
   `GET /health` through SOCKS5. The check does not verify the exit country.

## Identify the failing step

| Symptom | What to check |
| --- | --- |
| Linux keyring unavailable | Personal `login` requires `secret-tool` and an unlocked Secret Service session. Use `dexgram-vpn login --file` to store the number in `~/.config/dexgram-vpn/config.toml` in plain text, or `sudo dexgram-vpn login --system` for the system service. |
| Personal profile changed or busy | Finish any pending login or edit. Check which account you want to use before retrying. A switch can be cancelled with `dexgram-vpn disconnect` while the keyring is waiting. |
| Service configuration directory or file missing (`78/CONFIG`) | Run `sudo dexgram-vpn login --system` to create `/etc/dexgram-vpn/config.toml`, then [check and restart the service](systemd.md#3-install-on-nixos). |
| `connect` asks for a number after `login --system` | Run `sudo dexgram-vpn connect AT` to use the service. A regular user uses the personal profile or keyring. In a root shell, omit `sudo`. Check `dexgram-vpn connect --help` for `--system` if the prompt persists. |
| Unexpected argument `--country` or `--system` | Put the options after the command, as in `sudo dexgram-vpn connect --system --country AT`, or simply `sudo dexgram-vpn connect AT`. If `connect --help` lacks `--system`, [update the pinned revision and rebuild](../README.md#4-start-at-boot-and-update). |
| `Cannot verify the destination` followed by `cannot reach the DexGram API` | Older clients try to sign in through the current VPN before switching. [Update the CLI and service](../README.md#4-start-at-boot-and-update) and run `sudo dexgram-vpn connect AT`. The [local check](systemd.md#change-the-destination) uses the running service's server list. |
| Cannot resolve the API hostname | Check `systemctl is-active systemd-resolved` and `resolvectl status dexgram0` while TUN is connected. See [DNS setup](firewall.md#dns). A successful VPN login alone does not confirm that system DNS works. |
| No matching servers | Run `dexgram-vpn list` and check the filters and your subscription. |
| Engine missing | Use `nix-build`, `nix-shell`, `./scripts/fetch-engine` or `--client PATH`. The TrustTunnel endpoint package is for servers. |
| Probe failed on port 443 | Inspect the IPv4 and IPv6 results printed by `check`. Try `dexgram-vpn check --server SERVER_DOMAIN --ipv4-only`. |
| SOCKS5 port unavailable | Check whether another process is listening. Use `connect --port 1081` or another free port. |
| SOCKS5 code 04 or 05 | The proxy could not reach DexGram or the destination refused the connection. |
| Certificate rejected | Check the system clock and network. Keep certificate verification enabled. |
| Authentication rejected or 407 | Check the account and subscription. Share only the error code with support. |
| Service inactive or failed | Run `sudo dexgram-vpn service --check-config` and see the [service guide](systemd.md). |
| Disconnected while the service is running | Use `sudo dexgram-vpn status`. Personal and root connections use different control sockets. |
| Cannot report the foreground connection | Keep the terminal or output reader open until the process exits. If a protected TUN stopped, run `sudo dexgram-vpn firewall status` before reconnecting. |
| TUN setup stops before authentication | Run `sudo dexgram-vpn firewall check`. Check nftables, JSON support, Netfilter permissions, `iproute2` and `/dev/net/tun`. |
| `dexgram-vpn-exclude` reports missing `net_cls` | Check `grep -w net_cls /proc/cgroups` and the [kernel requirements](firewall.md#application-exclusions). The VPN itself can still run. |
| DexGram cannot remove application exclusion routes | Check `ip -4 rule show pref 30799` and `ip -6 rule show pref 30799`. If another network manager uses this priority, resolve the conflict with its administrator. Leave rules owned by other applications in place. Check `sudo dexgram-vpn firewall status` before reconnecting. |
| Local exclusion checks pass but the application times out | [Test direct connectivity](#test-direct-connectivity) separately from DNS. Update the running VPN service together with the launcher. |
| The browser still shows the VPN address | Close existing instances, including background processes. Run `dexgram-vpn-exclude --check` and [compare the two curl requests](../README.md#exclude-an-application). Check the `net_cls` line in `/proc/PID/cgroup` for the process opening the connection. |
| Internet is blocked after an error | Check `sudo dexgram-vpn firewall status` and `sudo dexgram-vpn lockdown-mode get`. Follow [safe recovery](firewall.md#recover-after-a-failure). |
| TUN is connected but names do not resolve | Direct DNS to a router is blocked even with LAN enabled. See [DNS recovery on NixOS](#recover-dns-on-nixos) and [DNS setup](firewall.md#dns). |
| DNS-over-HTTPS bootstrap failed | Check the physical network, system clock and HTTPS connectivity to the bootstrap resolver. A captive portal may require signing in before enabling protection. |
| Firewall integrity check failed | Inspect firewall manager reloads and ruleset replacement. The client tried to restore blocking before stopping. Verify the table before reconnecting. |

### Gateway probes

The default `--protocol auto` tries QUIC first. A failed initial probe
can add a delay on networks that block UDP. Use `--protocol http2` to
skip that probe. Compare [both protocols on the same gateway](../README.md#choose-the-vpn-protocol).

With HTTP/2 the initial [TrustTunnel probe](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/net/src/ping.cpp#L244-L258)
opens TCP and [waits for the first TLS response](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/net/src/tcp_socket.cpp#L1183-L1199).
A failure here can occur before VPN authentication. If all addresses fail
before gateway selection, `check` stops the engine and tries a direct TCP
connection to port 443 on each address. These checks time out after 2.5 seconds
per address and send no credentials or application data.

The Linux TrustTunnel 1.3.0 engine can [try TCP after a QUIC socket error](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/net/src/ping.cpp#L410-L415).
With `--protocol http3`, the CLI skips its own TCP checks and stops the
tunnel if the engine reports a TCP selection. A TCP probe can therefore
appear in a packet capture even with HTTP/3 required. Protected TUN opens
only the UDP gateway exception for that attempt.

Each engine attempt has up to 40 seconds to confirm the connection. If the
local proxy listener is still starting, the CLI briefly retries `/health`
without repeating authentication or device registration. Engine logs can
contain secrets. Keep raw logs, account numbers and configuration files private.

## Test direct connectivity

`dexgram-vpn-exclude --check` performs local checks only. These optional
HTTPS requests send the VPN and direct addresses to Cloudflare. They print
the HTTP status code without displaying either address.

```sh
curl -q -4sS --noproxy '*' --max-time 8 -o /dev/null -w 'VPN HTTP %{http_code}\n' https://1.1.1.1/
dexgram-vpn-exclude curl -q -4sS --noproxy '*' --max-time 8 -o /dev/null -w 'Direct HTTP %{http_code}\n' https://1.1.1.1/
dexgram-vpn-exclude curl -q -4sS --noproxy '*' --max-time 8 -o /dev/null -w 'Direct DNS HTTP %{http_code}\n' https://one.one.one.one/
```

An HTTP response, including a redirect such as `301`, confirms that the
server replied. If the second request times out, the failure also affects
traffic to a numeric address. Check the [direct routing requirements](firewall.md#application-exclusions).
If only the third fails with a name resolution error, check the system
resolver. To confirm which public IP the server sees, [compare the exit
addresses](../README.md#exclude-an-application).

## Recover DNS on NixOS

`DNS TrustTunnel default` describes the engine configuration. The protected
login can succeed using encrypted bootstrap DNS while other applications
still send queries to LAN routers. The kill switch blocks those direct
queries. Keep it enabled.

From a local terminal, check the current resolver and tunnel.

```sh
sudo dexgram-vpn status
systemctl is-active systemd-resolved
cat /etc/resolv.conf
```

If you see `# Generated by resolvconf` and only private router addresses,
enable `services.resolved.enable = true;` in `/etc/nixos/configuration.nix`,
at the same level as `services.dexgram-vpn`. Keep the existing VPN revision
and account. This is a system-wide choice. If you manage DNS yourself,
provide an equivalent link-specific configuration for `dexgram0`.

If DNS is already broken and the rebuild needs downloads, use this temporary
step **only with [openresolv](https://manpages.debian.org/trixie/openresolv/resolvconf.8.en.html)
and a connected, protected TUN**. It checks the route to a
[TrustTunnel DNS address](firewall.md#dns) before registering it as the
exclusive resolver. Stop if the route check fails.

```sh
ip -4 route get 46.243.231.30 | grep -w dexgram0 &&
printf 'nameserver 46.243.231.30\n' | sudo resolvconf -x -a dexgram0.dexgram &&
getent ahostsv4 debian.org
```

If you stay on openresolv, remove this temporary entry with
`sudo resolvconf -d dexgram0.dexgram` before disconnecting. Avoid editing
the generated `/etc/resolv.conf` by hand.

Apply the NixOS setting, restart the VPN to register its DNS servers and
check an application lookup.

```sh
sudo nixos-rebuild switch &&
systemctl is-active systemd-resolved &&
sudo systemctl restart dexgram-vpn &&
resolvectl status dexgram0 &&
getent ahostsv4 debian.org
```

Look for the `~.` routing domain on `dexgram0` and at least one IPv4
address from `getent`. The NixOS resolver normally exposes `127.0.0.53`
in `/etc/resolv.conf`. If the interface settings are missing, check the
[DNS guide](firewall.md#dns) and `sudo journalctl -u dexgram-vpn -b -n 50`.

## Test API behavior locally

The personal CLI accepts a custom HTTPS origin through `DEXGRAM_BACKEND_URL`.
The only permitted HTTP host is `127.0.0.1`. Use fictitious accounts for
local tests. Both `login --system` and the system service reject custom API origins.

The API client uses rustls and rejects redirects. If `DEXGRAM_PIN_PRIMARY` or
`DEXGRAM_PIN_BACKUP` is set, the CLI stops because it cannot enforce those
legacy certificate pins.
