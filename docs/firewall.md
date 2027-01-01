# System kill switch and DNS

Use a **local console** for the first connection. The system kill switch
affects all users in the machine's network namespace. An SSH session, a
virtual machine, a container or a shared Internet connection can lose access.
Keep the recovery commands available offline.

## Try it on NixOS

Run `nix-build` from the repository root. Replace `./result/bin/dexgram-vpn`
with the installed binary on other systems. Nix supplies the client engine,
`nft`, `ip` and `resolvectl`. You do not need to enable `nftables.service`
or switch the system firewall manager. These examples use a foreground
session with your personal profile. Stop the system service first if it
is running. To change the service location, see the [service guide](systemd.md#change-the-destination).

```sh
sudo ./result/bin/dexgram-vpn firewall check
sudo ./result/bin/dexgram-vpn connect --personal FR --tun --block-lan
```

`firewall check` asks `nft` to validate a representative IPv4 and IPv6
transaction without committing it. A successful check confirms the local
kernel accepts the rules. Check actual traffic separately.

In a second terminal, inspect the connection and request a clean stop.

```sh
sudo ./result/bin/dexgram-vpn status
sudo ./result/bin/dexgram-vpn firewall status
sudo ./result/bin/dexgram-vpn lockdown-mode get
sudo ./result/bin/dexgram-vpn disconnect
```

`status` follows the supervisor. `firewall status` reads the last policy
installed in the kernel. A policy named `connected` can outlive a killed
supervisor. It cannot confirm that the engine is still running.

## Lockdown

The normal kill switch is active for TUN sessions, including connection
setup and recovery. A deliberate disconnect allows direct traffic again.
Lockdown extends the block to the idle state. **Enabling lockdown while
disconnected blocks Internet access immediately.** A protected TUN can
still start. Prepare your account and install the client first.

```sh
sudo ./result/bin/dexgram-vpn lockdown-mode set on
sudo ./result/bin/dexgram-vpn connect --personal FR --tun
```

```sh
sudo ./result/bin/dexgram-vpn lockdown-mode set off
sudo ./result/bin/dexgram-vpn lockdown-mode reset
```

- `set on` and `set off` store a root-only override in
  `/var/lib/dexgram-vpn/lockdown`. `reset` removes it and reapplies the
  configured value. Choose one operation. Reset can re-enable blocking.
- A change during a protected session takes effect on disconnect. The
  session keeps its firewall until the engine has stopped.
- The default comes from `[killswitch].lockdown` in the TUN profile at
  `/etc/dexgram-vpn/config.toml`, or `false` if absent. System commands and
  the early boot unit always read this path. An alternate `service --config`
  applies only to that invocation.
- Kernel rules disappear at reboot. Enable the [system service](systemd.md)
  at boot to load protection before normal network setup. A manual CLI
  installation alone cannot enforce the saved preference during boot.
- SOCKS5, `list`, `login` and `check` do not change the firewall. They can
  be blocked while lockdown is active and the tunnel is down.

## Recover after a failure

First check `sudo dexgram-vpn status` and `sudo dexgram-vpn firewall status`.
A normal disconnect or Ctrl+C waits for TrustTunnel to restore routes and
DNS. A failed login, engine failure, forced stop or service restart keeps
the firewall in place. Retry a protected TUN to reconnect.

To restore direct Internet access deliberately, stop the system service if
it is installed and running. Stop any foreground TUN with Ctrl+C. Then run

```sh
sudo ./result/bin/dexgram-vpn firewall release
```

Release refuses to touch a live TUN session, a different owner's table or
a locked system. If lockdown is on and you want to disable it, use
`sudo ./result/bin/dexgram-vpn lockdown-mode set off`. This also removes
DexGram rules while idle. If the private lockdown file is damaged, the
client keeps blocking and reports the error. Use `lockdown-mode set on`
to restore the preference safely, or `set off` for deliberate recovery.
After a forced termination check for a surviving engine, stale routes or
DNS settings before releasing protection. The recovery command refuses
to remove the rules while `dexgram0` exists. Never flush the entire host
firewall to clear DexGram rules.

## Policy and limits

DexGram uses one `inet dexgram_vpn` nftables table. Each replacement is a
single [atomic ruleset transaction](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement).
The client checks its ownership marker, checks all three default-drop hooks
and reads the installed table back. The normal host firewall still applies.

| Phase | Temporary exceptions in addition to the baseline |
| --- | --- |
| `blocked` | None |
| `bootstrap` | Root TCP to the fixed bootstrap resolver addresses on port 443 |
| `api` | Root TCP to the resolved API addresses on the origin's port |
| `connecting` | Root traffic to the selected TrustTunnel gateway addresses on port 443, TCP for HTTP/2 or UDP for HTTP/3 |
| `connected` | The same gateway, the confirmed `dexgram0` device matched by name and index, and any active [application exclusions](#application-exclusions) |

- Automatic selection starts with a UDP gateway exception. After a failed
  QUIC probe the client stops the engine, verifies the firewall, then
  atomically replaces that exception with TCP for the same addresses.
  The kill switch remains active during the change. Bootstrap and login
  continue to use HTTPS over TCP.
- The baseline permits loopback, DHCP discovery, IPv6 neighbor discovery
  and related ICMP errors. Replies to endpoint connections are restricted
  to established inbound traffic. There is no general exemption for old
  outbound connections. Forwarded IP traffic is blocked.
- LAN access defaults to IPv4 private and link-local ranges and IPv6
  unique-local and link-local ranges. Set `allow_lan = false` or use
  `--block-lan` on untrusted networks. Allowing LAN can expose local
  services, private networks reached via a gateway and local proxies.
- Direct TCP and UDP DNS on ports 53 and 853 are blocked outside the TUN,
  including to private LAN resolvers. An application can still contact a
  local proxy or an HTTPS service on an allowed LAN. Use strict LAN blocking
  when this matters.
- On a reported connection loss the supervisor closes the TUN exception
  until TrustTunnel reports recovery. A missing route alone cannot open a
  physical Internet exit. A killed supervisor leaves its last rules and
  any associated exceptions in the kernel.
- The supervisor checks for table changes every two seconds while running.
  On a mismatch it attempts to restore blocking and stops the connection.
  A privileged service that flushes the firewall can create an exposure
  window. There is no continuous monitor while disconnected. On NixOS, check
  `networking.nftables.flushRuleset` before enabling the service. Test
  firewall reloads, suspend and boot ordering on the target machine.
- The firewall assumes trusted root processes. Endpoint exceptions match
  root, the transport and the exact destination, so other root processes can also use
  those sockets. Raw layer-2 traffic, other network namespaces, boot
  networking in the initramfs and a compromised host are outside its scope.
- `--no-killswitch` explicitly opts out for an interactive TUN. Service
  profiles can use `[killswitch].enabled = false`. Lockdown requires system
  protection. An opt-out can expose your public IP and DNS traffic. It
  leaves the engine's own `killswitch_enabled` flag enabled.

## Application exclusions

`dexgram-vpn-exclude COMMAND [ARG...]` starts a new program with direct
Internet access while the rest of the machine stays protected. This works
with the service or a protected foreground TUN. SOCKS5 is already opt-in
per application. An unprotected TUN cannot grant exclusions.

Run the launcher from a local login as your normal user, without `sudo`.
The program keeps your identity, environment, terminal and working
directory. The launcher uses the kernel's
[network classifier](https://docs.kernel.org/admin-guide/cgroup-v1/net_cls.html).
Its network class survives a change of systemd scope, including the move
that [Chromium makes when it initializes desktop portals](https://github.com/chromium/chromium/blob/159.0.8154.113/components/dbus/xdg/systemd.cc#L282-L330).
No application names or paths are configured.

```sh
grep -w net_cls /proc/cgroups
dexgram-vpn-exclude --check
dexgram-vpn-exclude cat /proc/self/cgroup
```

The first command should show `net_cls` with a final `1`. A hierarchy
number of `0` can mean the controller has yet to be mounted. The last
command should include a `net_cls` line ending in
`/dexgram-vpn-exclude-UID` with your numeric UID. The `0::` line describes
the separate cgroup v2 hierarchy and can change freely.

Only exclusions require `CONFIG_CGROUP_NET_CLASSID=y` and cgroup v1
support for `net_cls`. The
[boot options](https://docs.kernel.org/admin-guide/kernel-parameters.html)
`cgroup_no_v1=all`, `cgroup_no_v1=net_cls` or `cgroup_disable=net_cls`
prevent use of that controller. DexGram leaves boot settings alone.
`--check` requires a protected TUN and checks the actual class assignment,
[nftables `meta cgroup`](https://netfilter.org/projects/nftables/manpage.html),
conntrack, masquerading and local routes. It sends no external test request.
If any prerequisite is unavailable the launcher stops before running the
requested program. The VPN can run without this feature.

The supervisor obtains the UID and PID from the kernel over a separate
local socket. It verifies the executable against the launcher installed
beside the running client, checks credentials and uses `loginctl` to
confirm an active local login for ordinary users. An SSH-only account
or a lingering user manager does not qualify. This check applies at
launch and reconnect. Any program of an eligible account can invoke
the launcher. The supervisor never accepts a command, arguments or
target PID from the client.

- The supervisor uses an existing `net_cls` mount or mounts the controller
  under `/run/dexgram-vpn/net_cls` on demand. It assigns only the launcher
  to the user's network class before the launcher executes the program.
  An existing unrelated network class causes an error. The firewall checks
  both the socket UID and the associated class. Other applications of
  the same user keep the VPN policy.
- Public TCP and UDP flows use packet and connection mark `0x44475801`.
  IPv4 and IPv6 policy rules at priority `30799` consult the main table
  before [TrustTunnel's rules](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/net/src/os_tunnel_linux.cpp).
  At `output`, the firewall checks both marks, the socket owner and its
  network class. Linux can still report the original TUN device at this
  point. The `split_egress` filter checks the final interface at
  [`postrouting`](https://netfilter.org/projects/nftables/manpage.html)
  before source NAT. If the route changes back to the TUN, the filter
  drops the packet, even on an established connection. Only tracked
  replies receive the return exception. A host without native IPv6 may
  need an IPv4-only application setting. Host firewall rules still apply.
- On hosts with strict kernel reverse path filtering, check
  [`src_valid_mark`](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html)
  on the uplink and under `net.ipv4.conf.all`. One of them must be `1` so
  replies are validated against the marked route. DexGram leaves sysctls
  unchanged. Do not disable reverse path filtering.
- Loopback, LAN policy, TCP and UDP ports 53 and 853, and ICMP keep their
  normal rules. Use the system resolver for tunnel DNS. An application's
  own HTTPS resolver can see your direct IP. A proxy, an existing browser
  instance or a separately started service can open sockets outside the
  launched process tree. Verify the actual exit IP for your application.
- A reported tunnel outage or restart withdraws the exception. On a
  successful reconnect, DexGram tries to restore it for surviving classes.
  The root-only file `/run/dexgram-vpn/network-classes` records UIDs and
  kernel cgroup IDs. A recreated group needs a fresh launch request.
  Connections can break during a switch. Lockdown blocks direct Internet
  access while the VPN is down, including for previously excluded programs.
  A deliberate disconnect with lockdown off restores ordinary host routing.
- While an excluded process is running, `sudo dexgram-vpn firewall status`
  reports `application exclusions active`. The supervisor removes the
  exception and its policy rules after the last process leaves, normally
  within two seconds. After a forced termination the last rules can persist.
  Follow [recovery after a failure](#recover-after-a-failure).

## DNS

Before login a protected TUN resolves the API hostname using
[AdGuard's non-filtering DNS-over-HTTPS service](https://adguard-dns.io/kb/general/dns-providers/#non-filtering).
The client connects to fixed IPv4 and IPv6 addresses with TLS verification.
The resolver sees the source IP and API hostname. It receives no account
number, token or device ID. There is no plaintext DNS fallback. The resolver
exception closes before the API session begins.

Once connected, the pinned TrustTunnel engine asks `resolvectl` to install
[its interface DNS servers](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/net/src/os_tunnel.cpp#L219-L231)
[`46.243.231.30` and `46.243.231.31`](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/net/include/net/utils.h#L166-L169)
and the [`~.` routing domain](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/net/src/os_tunnel_linux.cpp#L300-L349).
On NixOS, `services.resolved.enable = true;` is one way to provide the
system DNS service. The [NixOS resolved module](https://github.com/NixOS/nixpkgs/blob/nixos-unstable/nixos/modules/system/boot/resolved.nix)
also connects NetworkManager to the resolver when NetworkManager is enabled.
Supplying the `resolvectl` executable alone cannot activate the resolver.
Check the service and [per-link settings](https://man7.org/linux/man-pages/man1/resolvectl.1.html)
while the VPN is connected.

```sh
systemctl is-active systemd-resolved
resolvectl status dexgram0
```

The protected TUN uses its own encrypted DNS bootstrap during login, so it
can connect even if the host resolver is unavailable. The running service
can still show its server list and validate a switch locally. Applications
that rely on system DNS still need a working resolver.

You can pass DNS upstreams to TrustTunnel with repeated `--dns` options
or the `[dns]` section in the service profile. An empty list keeps the
engine defaults. The bootstrap lookup is separate.

```sh
sudo ./result/bin/dexgram-vpn connect --personal FR --tun --dns https://dns.adguard-dns.com/dns-query
resolvectl status dexgram0
resolvectl query example.org
```

TrustTunnel can report a connected gateway even if system DNS setup fails.
The CLI warns when the engine reports this problem. On systems without
`systemd-resolved`, check the active resolver and routing manually. If it
uses a LAN DNS server, queries may fail while protected. DexGram never
overwrites `/etc/resolv.conf` or opens a direct DNS exception as a fallback.

## Verify the target host

On a NixOS machine with KVM, run the disposable VM test. It exercises the
real CLI with a local API fixture and a test engine that creates a TUN device.
It switches countries and servers and verifies that the device ID stays
the same. An ordinary local user launches two programs with the same UID.
Only the excluded program should reach the simulated uplink, even after
it changes systemd scopes. A separate probe changes the route of an
established UDP flow and checks that no marked packet enters the tunnel.
The test checks TCP and UDP, both IP families, DNS, policy conflicts,
cleanup, a reboot with lockdown, local sockets
and the official engine configuration. The second command boots a guest
with `net_cls` disabled to check that exclusions fail and the VPN stays up.
It never uses your account or the host's network configuration.

```sh
nix-build tests/nixos-firewall.nix --no-out-link
nix-build tests/nixos-firewall.nix --arg disableNetCls true --no-out-link
```

Run the isolated packet test from a trusted checkout as an ordinary user.
It needs `unshare`, user and network namespaces, `iproute2`, `nftables`,
IPv6 and the dummy network driver. The test re-executes itself in a new
network namespace and refuses to change a populated one. It uses no account,
real uplink, TUN device or persistent profile.

```sh
nix-shell --run 'cargo test --locked -p dexgram-cli --features netns-test --lib firewall::netns::isolated_firewall -- --exact --ignored --nocapture'
```

On other distributions run the same Cargo command with the prerequisites
installed. If the distribution disallows unprivileged user namespaces, use
a disposable Linux VM with the required test privileges.

Before relying on a release, repeat the following in a disposable VM on
each target distribution, including NixOS, Debian, Ubuntu and RHEL.

1. Run `firewall check`. Confirm a pre-existing, unrelated firewall table
   survives connection, retries and disconnect.
2. Start a protected TUN. Check its IPv4 and IPv6 routes and active DNS.
   Confirm the external IP changes using an endpoint you trust.
3. Watch the physical interface from outside the VM. Exercise TCP, UDP,
   IPv4, IPv6 and DNS during link loss and recovery. Check that existing
   application connections cannot resume outside the VPN.
4. Force the engine to exit, restart the service, and verify that traffic
   remains blocked between attempts. Repeat with lockdown on and off.
5. Check manual disconnect, LAN access, firewall manager reloads, and a
   cold boot with a capture running before the guest starts.
