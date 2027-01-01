# Test DexGram VPN on Debian or Ubuntu

The first experimental package targets **Debian 13, amd64**. Ubuntu 24.04
is a candidate for testing. A live tunnel, DNS, firewall and boot sequence
still need validation on both systems. The Debian 13 build needs at least
glibc 2.39. Do not force it onto Debian 12 or Ubuntu 22.04.

## Install

Use a local console or a disposable VM with systemd. Remove any older manual
installation from `/usr/local` and check for local unit overrides in
`/etc/systemd/system` before switching to the package. Keep your account
profile and device ID. Download the matching `.deb` and `.deb.sha256`
from the [same release](https://github.com/dexgram/vpn-linux-cli/releases).
In the download directory, run the following for version 0.1.0.

```sh
sha256sum -c dexgram-vpn_0.1.0-1_amd64.deb.sha256 &&
sudo apt install ./dexgram-vpn_0.1.0-1_amd64.deb
dexgram-vpn --version
```

The release package includes TrustTunnel. Installation leaves the VPN
stopped on a new machine. It creates no profile, changes no DNS settings
and does not enable either unit. `libsecret-tools` and a desktop Secret
Service are needed for a personal keyring login. A system login works
without them.

### Optional Linux desktop

The local build `./scripts/build-deb --with-gui` adds the Iced window,
launcher and desktop units to the same package. It requires systemd 254
or later. For the 0.1.5 development build, run these commands from
`target/dist/` on amd64.

```sh
sha256sum -c dexgram-vpn_0.1.5-1+gui1_amd64.deb.sha256 &&
sudo apt install ./dexgram-vpn_0.1.5-1+gui1_amd64.deb
dexgram-vpn-gui
```

Run the window as your desktop user. The desktop socket starts disabled.
Follow the [desktop guide](desktop.md#system-vpn-access) to authorize
system access. The package also installs the guide at
`/usr/share/doc/dexgram-vpn/desktop.md`.

### Excluding an application

Packages from 0.1.3 onward also install
`/usr/bin/dexgram-vpn-exclude`. The published 0.1.0 package predates this
feature. After upgrading, restart the VPN service to load the matching
supervisor. From a local user session with a protected TUN connected, run
the following commands without `sudo`.

```sh
grep -w net_cls /proc/cgroups
dexgram-vpn-exclude --check
```

Only exclusions require `CONFIG_CGROUP_NET_CLASSID=y` and a usable cgroup
v1 `net_cls` controller. A final `1` on the `net_cls` line is a preliminary
check. The running service must also be able to use the controller and
install the nftables rules. `--check` tests both. Kernel configurations
vary across distributions and releases. An unsupported kernel can still
run the VPN. Debian 13 and Ubuntu 24.04 LTS remain test targets.

On a minimal installation check that `libpam-systemd` is installed and
`systemd-logind` is running. An account with only a remote SSH session
cannot request an exclusion. No system-wide polkit rule is needed.

See [application exclusions](https://github.com/dexgram/vpn-linux-cli/blob/main/docs/firewall.md#application-exclusions)
for the network requirements and privacy implications.

### Only for a package with `~external` in its name

This local test build needs a separate TrustTunnel client. Use these
commands in place of the release installation commands above. Download
and verify the pinned archive as your normal user. The personal client
can use this directory directly.

```sh
sha256sum -c dexgram-vpn_0.1.5~external1-1_amd64.deb.sha256 &&
sudo apt install curl ./dexgram-vpn_0.1.5~external1-1_amd64.deb
engine="$HOME/.local/opt/trusttunnel_client"
/usr/libexec/dexgram-vpn/fetch-engine --output "$engine"
```

For TUN or systemd, also install the verified files in a root-owned
location. Skip these commands if you already manage an engine in `/opt`.

```sh
sudo install -Dm755 "$engine/trusttunnel_client" /opt/trusttunnel_client/trusttunnel_client
sudo install -Dm644 "$engine/LICENSE" /opt/trusttunnel_client/LICENSE
```

## Check the connection

First try the SOCKS5 self-test as your usual user. Enter the account number
at the prompt. This does not change system routes or DNS.

```sh
dexgram-vpn check FR
```

For system-wide TUN, check `/dev/net/tun` and run `resolvectl status`.
TrustTunnel uses systemd-resolved for automatic DNS. The package only
suggests it because [installing systemd-resolved on Debian changes
`/etc/resolv.conf`](https://packages.debian.org/trixie/systemd-resolved).
On a test VM where you want it to manage DNS, run
`sudo apt install systemd-resolved` and verify `resolvectl status` again.
Resolve any system DNS problems before starting TUN.

**TUN can interrupt SSH.** Stop other VPNs first. Skip the login if this
machine already has a system profile.

```sh
sudo dexgram-vpn login --system --country FR
sudo dexgram-vpn service --check-config &&
sudo dexgram-vpn firewall check &&
sudo dexgram-vpn connect
sudo dexgram-vpn status
resolvectl status dexgram0
getent ahostsv4 www.debian.org
```

After checking DNS and HTTPS, use `sudo dexgram-vpn connect AT` to switch.
To start at boot, run `sudo systemctl enable dexgram-vpn.service`. This
unit pulls in the early firewall unit. Check the VPN again after reboot.

## Upgrade or remove

Install the new file with `sudo apt install ./PACKAGE.deb`. The package
leaves an existing session running. Use `sudo systemctl restart dexgram-vpn`
from a local console to switch an active service to the new binary.

Before removing a desktop build, quit the interface and disable the
socket with `sudo systemctl disable --now dexgram-vpn-desktop.socket`.
Remove unneeded group memberships separately. Stop foreground sessions
and run the following before removing either build.

```sh
sudo systemctl disable --now dexgram-vpn.service
sudo dexgram-vpn firewall status
```

If a policy remains, review [firewall recovery](https://github.com/dexgram/vpn-linux-cli/blob/main/docs/firewall.md#recover-after-a-failure)
while the CLI is still installed. Removal stops if the service is active
or the DexGram firewall table is detected. Once the policy is absent, run
`sudo apt remove dexgram-vpn`. The package leaves user-created profiles,
the system account in `/etc/dexgram-vpn/config.toml`, device state under
`/var/lib/dexgram-vpn` and any separately installed engine in place.
