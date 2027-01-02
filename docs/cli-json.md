# DexGram CLI JSON contract

Run `dexgram-vpn json` for a short text guide with examples. All three CLIs
support `--json` on `list`, its alias `servers`, `profile` and `status`, plus
`exit-ip` for an explicit network check. Place the flag after the command.
Linux also exposes installed firewall rules and the effective lockdown
preference. Windows can report its service lifecycle separately.

## Reading a response

Capture stdout and stderr separately. Each response is one UTF-8 JSON object
followed by a newline. Diagnostics, including notices about saved profiles
and cached loads, go to stderr. Read the exit code even when stdout contains
valid JSON.

| Command | Exit code | stdout |
|---|---|---|
| `list --json` or `servers --json` | 0 | A nonempty server list |
| `list --json` or `servers --json` | 1 | Empty on account, filter, catalog or API failure, including no matches |
| `status --json` | 0 | A connection snapshot, including `disconnected` |
| `status --json` | 1 | An `unavailable` snapshot if the status query failed |
| `list --json --json-version 2` | 1 | A public error code for a failed lookup |
| `profile --json` | 0 / 1 | Configured or missing / unavailable |
| Windows `service status --json` | 0 / 1 | Windows service state / unavailable |
| Linux `firewall status --json`, `lockdown-mode get --json` | 0 / 1 | Current snapshot / unavailable |
| `exit-ip --json` | 0 / 1 | Observed exit address / unavailable |
| Any command | 2 | Empty on argument parsing errors, including an unsupported flag |

An output failure can leave a partial document. Discard incomplete or
malformed responses. Treat an unreadable status as unknown. A consumer
closing a pipe early may still see a successful process exit.

The integer `version` identifies the JSON contract independently of the
package version. Check for the requested version before interpreting the
document. Version 1 is the default. Only `status`, `list` and `servers`
accept `--json-version 1` or `--json-version 2` alongside `--json`. Ignore
object key order and additional fields. Treat unknown versions, states
and connection modes as unsupported. Keep credentials, account numbers,
device IDs, gateway IP addresses, raw engine logs and DNS upstream URLs
out of these documents.

## Platform differences

Windows and macOS use the same schema for [SOCKS5 and TUN](native-cli.md),
including connections managed by the [native services](native-desktop.md#system-tunnels).
Run `login` once, then use `list --json` or `servers --json` under the same
OS account. Alternatively, supply one number through a private pipe with
`list --account-stdin --json`. This bypasses the [saved login](native-cli.md#save-or-forget-an-account)
for one request. The native clients have no `--personal` or `--system` flags.
`status --json` reads a live foreground session first. Otherwise, on either OS,
it queries the installed service. The command needs no login. An installed
but unreachable service returns `unavailable` and exit code 1. The GUI
should query this command when it opens, even if it did not launch the
connection. On Windows, `service status --json` returns a v1 object such as
`{"version":1,"state":"running"}`. Other values are `absent`, `starting`,
`stopping`, `stopped` and `unavailable`. Only the last one indicates a
failed inspection. A running service can have no active tunnel.

In the default TUN mode the state stays `connecting` or `recovering` until
the gateway, local interface and tunnel-bound health request are confirmed.
The `verifying` state and `port` field apply only to SOCKS5. The native
preview uses TrustTunnel's default DNS. Unconfirmed engine DNS setup
prevents a connected reply. A foreground TUN reports `killSwitch: false`.
For a managed TUN the service verifies its WFP filters or delegated PF
rules before reporting `killSwitch: true`. This field describes the
connected session. It cannot establish leak freedom, persistence across a
reboot or whether filters remain after an error. See the
[alpha limitations](native-desktop.md#system-tunnels).

```json
{"version":1,"state":"connected","server":{"country":"FR","city":"Paris","domain":"fr.test"},"connection":{"mode":"tun","killSwitch":false,"dns":"default","dnsWarning":false,"lanDnsOnly":false}}
```

The examples below include Linux-only profile, service and firewall options.

## Server lists

```sh
dexgram-vpn list --personal --json
dexgram-vpn servers CA --city "Québec" --json
sudo dexgram-vpn list --system --json
```

```json
{"version":1,"servers":[{"country":"CA","city":"Québec","domain":"ca.test","loadRate":25,"premiumOnly":false}]}
```

The same profile selection and destination filters apply to both output
formats. A personal query needs a saved account or a number supplied through
`--account-stdin`. A missing account fails without prompting on the terminal.
The keyring may still require unlocking. A system query can reuse the
running service's catalog. Those loads reflect the time of connection.
Listing servers never registers a device or requests VPN credentials.

`servers` is ordered by increasing `loadRate`, then by `domain`. Each row has
the following fields.

| Field | Type | Meaning |
|---|---|---|
| `country` | string | Two ASCII letters from the catalog |
| `city` | string | Original city name, including Unicode characters |
| `domain` | string | Exact server domain accepted by `--server` |
| `loadRate` | integer | Load percentage from 0 to 100 |
| `premiumOnly` | boolean | Whether access requires a premium plan |

### Catalog errors in version 2

```sh
dexgram-vpn list --personal --json --json-version 2
```

Success uses the same fields as v1 with `"version":2`. On failure the
command exits with code 1 and writes a document such as

```json
{"version":2,"error":"accountMissing"}
```

| `error` | Meaning |
|---|---|
| `accountMissing` | The chosen profile has no saved account. |
| `accountRejected` | The API rejected the account. |
| `noMatchingServers` | The catalog contains no server satisfying the filters. |
| `unavailable` | The lookup failed for another reason, including access, parsing or transport errors. |

Version 1 still leaves stdout empty on a failed lookup.

## Connection status

```sh
dexgram-vpn status --json
sudo dexgram-vpn status --json
```

On Linux, the query addresses the local control socket for the effective Linux user.
The first command normally inspects a personal connection. The second
inspects the root connection, including the system service. The query
needs no login and does not contact the backend or test the exit country.
With [desktop access](desktop.md#system-vpn-access), an ordinary user can
request the second scope with `status --system --json`. The two queries
remain independent. A failed system query never returns a personal status.

| `state` | Additional fields | Meaning |
|---|---|---|
| `disconnected` | None | No active supervisor for this user |
| `connecting` | Optional `server` | Starting up. The server appears once selected. |
| `verifying` | `server`, `port` | Checking traffic through the local SOCKS5 proxy |
| `connected` | `server`, `connection` | The supervisor confirmed the current connection |
| `recovering` | `server` | The connection was interrupted and is awaiting confirmation |
| `stopping` | None | Shutdown or a handoff has been requested |
| `unavailable` | `reason` | The CLI could not obtain a reliable state |

`server` contains `country`, `city` and `domain` as in the catalog.
For status only, `city` can be `null` to keep a control reply within
2,048 bytes. The domain still identifies the selected server. A single
query returns a snapshot. Polling can skip intermediate states.

```json
{"version":1,"state":"disconnected"}
```

```json
{"version":1,"state":"verifying","server":{"country":"CA","city":"Québec","domain":"ca.test"},"port":1080}
```

```json
{"version":1,"state":"connected","server":{"country":"CA","city":"Québec","domain":"ca.test"},"connection":{"mode":"socks5","port":1080}}
```

A SOCKS5 `port` is an integer from 1 to 65535 on `127.0.0.1`. Wait for
`connected` before using it. Recovery requires a fresh traffic check.

```json
{"version":1,"state":"connected","server":{"country":"FR","city":"Paris","domain":"fr.test"},"connection":{"mode":"tun","killSwitch":true,"dns":"custom","dnsWarning":false,"lanDnsOnly":false}}
```

| TUN field | Meaning |
|---|---|
| `killSwitch` | Boolean indicating whether the system kill switch is enabled for this session |
| `dns` | `default` for TrustTunnel defaults or `custom` for configured upstreams |
| `dnsWarning` | True if the engine reported that system DNS setup was unconfirmed |
| `lanDnsOnly` | True when a protected session detects only LAN nameservers in `/etc/resolv.conf` at query time |

A false DNS advisory cannot guarantee DNS works. For example, an unreadable
resolver file suppresses the LAN advisory. JSON status does not inspect
firewall rules. On Linux, blocking rules can remain after a disconnect.
Use `sudo dexgram-vpn firewall status` for a separate [firewall check](firewall.md).

### Confirmed protocol in version 2

```sh
dexgram-vpn status --json --json-version 2
```

```json
{"version":2,"state":"connected","server":{"country":"FR","city":"Paris","domain":"fr.test"},"connection":{"mode":"tun","killSwitch":true,"dns":"default","dnsWarning":false,"lanDnsOnly":false},"protocol":"http3"}
```

The optional top-level `protocol` is `http2` or `http3` on a confirmed
connection. It is absent while recovering or when the supervisor has no
confirmed transport. Never fill it from a profile preference. Version 1
omits this field.

### Unavailable status

```json
{"version":1,"state":"unavailable","reason":"legacy"}
```

| `reason` | Meaning |
|---|---|
| `legacy` | The running VPN predates structured status. Restart it with the updated CLI when convenient. Text status remains available. |
| `control` | The query failed, timed out or received an invalid or unsupported control response. |
| `internal` | The running process could not supply a consistent snapshot. |

An unavailable status gives no evidence that the tunnel has stopped.
Keep that state visible and let the user decide whether to restart the VPN.

## Exit IP

```sh
dexgram-vpn exit-ip --system --json  # Linux system VPN
dexgram-vpn exit-ip --json           # Native CLI or Linux caller’s tunnel
```

This separate command requires a confirmed TUN. It sends an anonymous
HTTPS request to `https://checkip.dexgram.app/ip` with redirects and proxies
disabled. The address is the one observed for this request. A single
response cannot establish the exit country or prove all traffic uses the VPN.
Linux binds to dexgram0. Windows and macOS bind to the native tunnel IPv4
source. macOS additionally binds to the confirmed utun interface.

Success returns JSON v1 with the gateway domain and an IPv4 or IPv6 literal.

```json
{"version":1,"domain":"fr.test","ip":"192.0.2.1"}
```

A missing tunnel, SOCKS5 session, failed request, invalid address or changed
gateway returns `{"version":1,"state":"unavailable"}` and exit code 1.
Discard the address when the tunnel changes. Neither version of `status`
performs this check or includes the address.

## Profile metadata

Use `dexgram-vpn profile --json` on all three platforms. Windows and macOS
always report `scope` as `personal`. Their CLI checks the current origin's
credential in Credential Manager or Keychain. The OS may ask for access.
Poll `status` for connection changes and query the profile at startup or
after an explicit action. A configured native account uses `keyring` and
omits `mode`. The lookup makes no network request.

### Linux profile metadata

```sh
dexgram-vpn profile --personal --json
dexgram-vpn profile --system --json
```

```json
{"version":1,"scope":"personal","account":"configured","storage":"keyring","protocolPreference":"auto"}
```

```json
{"version":1,"scope":"system","account":"configured","storage":"file","mode":"tun","protocolPreference":"http3"}
```

The default is the personal profile of the invoking user. A local
`configured` result describes a saved file or keyring reference. The CLI
does not unlock the keyring, authenticate, check a subscription or migrate a
profile. The system profile uses a private file and reports `mode` as `tun`
or `socks5`. `protocolPreference` is `auto`, `http2` or `http3`.

An absent login gives `"account":"missing"` and exit code 0. A personal
profile can still supply its preference. Failed access or validation gives
`"account":"unavailable"` and exit code 1. Both preserve `scope` and omit
`storage` and `mode`.

## Linux firewall and lockdown

```sh
dexgram-vpn firewall status --json
dexgram-vpn lockdown-mode get --json
```

```json
{"version":1,"state":"installed","policy":"blocked","exclusions":false}
```

```json
{"version":1,"enabled":true}
```

The first query describes the DexGram nftables table. A recognized
`policy` is `blocked`, `bootstrap`, `api`, `connecting` or `connected`.
`exclusions` describes application exclusions. An absent table yields
`{"version":1,"state":"absent"}`. The second query reads the effective
lockdown setting including a persistent override. Either lookup can return
`{"version":1,"state":"unavailable"}` and exit code 1. Never interpret a
failed lookup as an inactive firewall or disabled lockdown.

These queries and the explicit system profile require root or the
[optional desktop socket](desktop.md#system-vpn-access). The socket grants
no permission to release firewall rules or change lockdown.
