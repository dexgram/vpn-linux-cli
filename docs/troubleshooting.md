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
| TUN setup stops before authentication | Run `sudo dexgram-vpn firewall check`. Check nftables, JSON support, Netfilter permissions, `iproute2` and `/dev/net/tun`. |
| Internet is blocked after an error | Check `sudo dexgram-vpn firewall status` and `sudo dexgram-vpn lockdown-mode get`. Follow [safe recovery](firewall.md#recover-after-a-failure). |
| DNS works in SOCKS5 but fails in TUN | Check `resolvectl status dexgram0`. Direct queries to a router's DNS port are blocked even with LAN enabled. See [DNS setup](firewall.md#dns). |
| DNS-over-HTTPS bootstrap failed | Check the physical network, system clock and HTTPS connectivity to the bootstrap resolver. A captive portal may require signing in before enabling protection. |
| Firewall integrity check failed | Inspect firewall manager reloads and ruleset replacement. The client tried to restore blocking before stopping. Verify the table before reconnecting. |

The initial [TrustTunnel probe](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/net/src/ping.cpp#L244-L258)
opens TCP and [waits for the first TLS response](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/net/src/tcp_socket.cpp#L1183-L1199).
A failure here can occur before VPN authentication. If all addresses fail
before gateway selection, `check` stops the engine and tries a direct TCP
connection to port 443 on each address. These checks time out after 2.5 seconds
per address and send no credentials or application data.

The engine has 40 seconds per server to confirm the connection. If the
local proxy listener is still starting, the CLI briefly retries `/health`
without repeating authentication or device registration. Engine logs can
contain secrets. Keep raw logs, account numbers and configuration files private.

## Test API behavior locally

The personal CLI accepts a custom HTTPS origin through `DEXGRAM_BACKEND_URL`.
The only permitted HTTP host is `127.0.0.1`. Use fictitious accounts for
local tests. Both `login --system` and the system service reject custom API origins.

The API client uses rustls and rejects redirects. If `DEXGRAM_PIN_PRIMARY` or
`DEXGRAM_PIN_BACKUP` is set, the CLI stops because it cannot enforce those
legacy certificate pins.
