# DexGram VPN

`dexgram-vpn` is a Rust command-line client for DexGram VPN. You need
an active subscription and your 16-digit DexGram account number.

> [!NOTE]
> **0.1.5 is in development.** Try the [Windows and macOS CLIs](docs/native-cli.md)
> with an experimental [system tunnel](docs/native-cli.md#system-tunnel).
> Run [`login`](docs/native-cli.md#save-or-forget-an-account) once to reuse
> your account from Windows Credential Manager or macOS Keychain.
> `connect FR` uses Wintun on Windows and utun on macOS by default.
> Install the optional [Windows service](docs/native-cli.md#windows-service)
> once to run `connect` and `disconnect` in the same regular PowerShell.
> Use `connect FR --socks5` for a local proxy without administrator rights.
> Both native bundles support [full removal](docs/native-cli.md#uninstall)
> with `--uninstall`, including saved logins and the local device ID.
> The [native workflow](.github/workflows/native-cli.yml) builds test bundles
> with the matching TrustTunnel engine on new [stable, alpha or beta tags](docs/releasing.md#publish-from-a-tag).
> See the [roadmap](todo.md).

The instructions below cover **Linux**. Its independent CLI uses the
official [TrustTunnel client](https://github.com/TrustTunnel/TrustTunnelClient)
to run a SOCKS5 proxy for selected applications or a TUN interface for
the whole machine.

| Distribution | Installation | Testing status |
| --- | --- | --- |
| Debian 13 | [`.deb` for amd64](#install-on-debian-and-ubuntu) | **Experimental.** Package checks passed. Live VPN untested. |
| Ubuntu 24.04 LTS | [`.deb` for amd64](#install-on-debian-and-ubuntu) | **Experimental.** Installation and live VPN untested. |
| NixOS | [Module for x86_64 and aarch64](#install-the-system-vpn-on-nixos) | Live connection tested. Boot and firewall recovery still need testing. |

Already installed? [Check the connection](#first-connection),
[save your account](#save-your-account),
[switch countries or servers](#switch-countries-or-servers) or
[exclude an application](#exclude-an-application).

## Install on Debian and Ubuntu

> [!IMPORTANT]
> **Debian and Ubuntu both need testing.** Use a disposable VM or a local
> test machine with systemd. On both distributions, we still need to verify
> a live tunnel, DNS, recovery after a network outage and startup at boot.

### Install a published release

Choose a [published release](https://github.com/dexgram/vpn-linux-cli/releases/latest)
and download the `amd64` package built on Debian 13. Check that
`dpkg --print-architecture` prints `amd64`. This build requires glibc 2.39
or newer. Do not force installation on Debian 12 or Ubuntu 22.04.

Download both files to the same directory. The example below uses
[0.1.0](https://github.com/dexgram/vpn-linux-cli/releases/tag/0.1.0).
Use the filenames from your release.

- [dexgram-vpn_0.1.0-1_amd64.deb](https://github.com/dexgram/vpn-linux-cli/releases/download/0.1.0/dexgram-vpn_0.1.0-1_amd64.deb)
- [dexgram-vpn_0.1.0-1_amd64.deb.sha256](https://github.com/dexgram/vpn-linux-cli/releases/download/0.1.0/dexgram-vpn_0.1.0-1_amd64.deb.sha256)

From that directory, verify the checksum and install with APT.

```sh
sha256sum --check dexgram-vpn_0.1.0-1_amd64.deb.sha256 &&
sudo apt install ./dexgram-vpn_0.1.0-1_amd64.deb &&
dexgram-vpn --version
```

The package includes the CLI, TrustTunnel and both systemd units. APT
installs the required networking tools. A fresh installation leaves the
VPN stopped and disabled at boot. It creates no account profile. See the
[package guide](docs/debian.md) if you previously installed from source.

For a [SOCKS5 proxy](#use-a-local-socks5-proxy), you can skip system DNS
setup. For a system-wide VPN, check the resolver on [Debian 13](#debian-13)
or [Ubuntu 24.04 LTS](#ubuntu-2404-lts) before connecting.

### Test a local build on Debian or Ubuntu

From the workspace root, [build the package](docs/releasing.md#test-a-local-debian-build)
and install it locally. For the 0.1.5 development build on amd64, run

```sh
./scripts/build-deb
cd target/dist
sha256sum --check dexgram-vpn_0.1.5-1_amd64.deb.sha256 &&
sudo apt install ./dexgram-vpn_0.1.5-1_amd64.deb
```

If you already installed another test build with the same version, run
`sudo apt install --reinstall ./dexgram-vpn_0.1.5-1_amd64.deb` instead.
If upgrading a running service, restart it from a local console with
`sudo systemctl restart dexgram-vpn`. This interrupts the connection.

### Debian 13

Run `resolvectl status`. The DexGram package leaves your DNS setup in place.
If `resolvectl` is missing, the following commands install systemd-resolved
and check its status. Use them only if you want to
[switch Debian's DNS management to systemd-resolved](https://packages.debian.org/trixie/systemd-resolved).
Installing it replaces `/etc/resolv.conf`.

```sh
sudo apt install systemd-resolved
resolvectl status
```

If you manage DNS another way, check that your resolver can use the
[tunnel DNS settings](docs/firewall.md#dns) before starting TUN.

### Ubuntu 24.04 LTS

Use the same `amd64` package. Check whether
[Ubuntu already uses systemd-resolved](https://documentation.ubuntu.com/server/explanation/networking/configuring-networks/).

```sh
systemctl is-active systemd-resolved
resolvectl status
```

If the service is active and DNS works, keep the current setup. If either
check fails, resolve the DNS issue before enabling system-wide routing.

### Test the installation

On either distribution, start with the [first connection](#first-connection)
and [verify DNS and HTTPS](#verify-dns-and-https) before enabling startup
at boot. Use the [firewall checklist](docs/firewall.md#verify-the-target-host)
to test network outages and recovery on a disposable machine.

## Install the system VPN on NixOS

The [NixOS module](nixos-module.nix) installs the CLI, TrustTunnel, networking
tools and systemd units. To build 0.1.5, use a `nixpkgs` revision that
provides Rust and Cargo 1.88 or newer.

Open `/etc/nixos/configuration.nix` with `sudoedit`.
Choose **one** of the following imports and add it inside your existing
`imports = [ ... ];` list. Keep the other imports. All three options work without
flakes or a local checkout.

### Follow stable releases on NixOS

```nix
# DexGram VPN
(let
  dexgram = builtins.fetchTarball
    "https://github.com/dexgram/vpn-linux-cli/releases/latest/download/dexgram-vpn-nixos.tar.gz";
in "${dexgram}/nixos-module.nix")
```

Nix checks the [latest stable release asset](https://docs.github.com/en/repositories/releasing-projects-on-github/linking-to-releases)
on rebuild. Drafts and prereleases are excluded. The URL has no pinned
hash, so you trust each future release to supply system configuration code.

If `dexgram` is already defined in a top-level `let`, replace its assignment
there and use `"${dexgram}/nixos-module.nix"` in `imports`. Remove `.outPath`
when switching from `fetchGit` to `fetchTarball`.

### Pin a specific revision

To keep the module source fixed, pin a reviewed commit. This example uses
the [commit for release 0.1.0](https://github.com/dexgram/vpn-linux-cli/commit/bce52033bdb1679e00ca7fcd4b6a4abc9c0b7aa3).

```nix
# DexGram VPN
(let
  dexgram = builtins.fetchGit {
    url = "https://github.com/dexgram/vpn-linux-cli.git";
    ref = "main";
    rev = "bce52033bdb1679e00ca7fcd4b6a4abc9c0b7aa3";
  };
in "${dexgram.outPath}/nixos-module.nix")
```

### Test `main` on NixOS

To test the development version, use this import to follow `main` on GitHub.
If you already have a top-level `dexgram = builtins.fetchGit` block,
change its `ref` to `"refs/heads/main"` and remove any pinned `rev`.
Keep your existing `imports` entry.

```nix
# DexGram VPN development branch
(let
  dexgram = builtins.fetchGit {
    url = "https://github.com/dexgram/vpn-linux-cli.git";
    ref = "refs/heads/main";
  };
in "${dexgram.outPath}/nixos-module.nix")
```

This trusts new commits on the branch at rebuild time.
[Nix caches the branch](https://nix.dev/manual/nix/stable/language/builtins.html#builtins-fetchGit).
To test the latest pushed commit, run `sudo nixos-rebuild test --option tarball-ttl 0`
from a local console after configuring the service below. Return to the
stable import when testing is complete.

### Configure the service

Place these settings **outside** the imports list. Declare each option
only once. Leave `autoStart` off until you have created the system profile
and tested the connection.

```nix
# DexGram VPN
services.resolved.enable = true;
services.dexgram-vpn = {
  enable = true;
  autoStart = false;
};
```

Enable `systemd-resolved` for automatic tunnel DNS. **Keep the account
number out of `configuration.nix`, Git and the Nix store.** Apply the
configuration and check the installation.

```sh
sudo nixos-rebuild switch &&
systemctl is-active systemd-resolved &&
dexgram-vpn --version
```

Continue to [First connection](#first-connection). If you enabled the resolver
with the VPN already running, restart the service once with
`sudo systemctl restart dexgram-vpn` to register the tunnel DNS settings.
See [DNS recovery on NixOS](docs/troubleshooting.md#recover-dns-on-nixos)
if DNS problems prevent a rebuild.

## First connection

These steps apply to all three distributions. If you already have a
system profile, [check and start the VPN](#3-check-and-start-the-vpn).

### 1. Check the proxy

Run this as your regular user. Enter your account number at the hidden
prompt if you have no saved personal account.

```sh
dexgram-vpn check FR
```

`Check passed` means DexGram's `/health` endpoint responded through a
temporary SOCKS5 proxy. The proxy closes automatically. The check can
register a device but does not save the account number or change system
routes, DNS or firewall rules.

To route only selected applications, follow the [SOCKS5 instructions](#use-a-local-socks5-proxy).
For the system-wide VPN, continue below.

### 2. Sign in once

Run the command from your normal account with `sudo` so the service can
reuse your device ID. Enter the account number at the hidden prompt.

```sh
sudo dexgram-vpn login --system --country FR
```

Replace `FR` with a two-letter country code or omit `--country FR` for
automatic selection on a new profile. The command creates the root-only
file `/etc/dexgram-vpn/config.toml` with TUN and the system kill switch
enabled. Leave `upstreams = []` under `[dns]` for TrustTunnel's defaults.

### 3. Check and start the VPN

> [!WARNING]
> Use a local console and stop other VPNs first. TUN changes system routes
> and DNS. It can disconnect SSH or interrupt container traffic. The kill
> switch can keep Internet access blocked if the connection fails.

Check that `/dev/net/tun` exists. The first two commands below validate
the profile and test the nftables rules without applying them.

```sh
sudo dexgram-vpn service --check-config &&
sudo dexgram-vpn firewall check &&
sudo dexgram-vpn connect --system &&
sudo dexgram-vpn status
```

Look for `Connected to` and `system kill switch on`. To stop the service,
run `sudo systemctl stop dexgram-vpn`. If a failed connection leaves the
network blocked, follow [firewall recovery](#kill-switch-and-recovery).

#### Verify DNS and HTTPS

With `systemd-resolved` active, look for the `~.` routing domain on
`dexgram0`. Check that a hostname resolves and an HTTPS request succeeds.

```sh
resolvectl status dexgram0
getent ahostsv4 www.debian.org
curl -fsS --max-time 15 -o /dev/null -w 'HTTP %{http_code}\n' https://www.debian.org/
```

If `curl` is missing, use a browser for the HTTPS check. These tests
confirm DNS and web access. They do not verify the exit country.

- **Connected but names do not resolve.** The kill switch blocks direct DNS
  queries to LAN routers. Review the [DNS setup](docs/firewall.md#dns)
  and the resolver steps for your distribution.
- **`ping` resolves a name but gets no replies.** The server or destination
  may block ICMP. [TrustTunnel's ICMP forwarding](https://github.com/TrustTunnel/TrustTunnel/blob/master/CONFIGURATION.md#icmp-settings)
  is optional. HTTPS can still work.

### 4. Start at boot and update

Enable startup only after a successful connection. After reboot, check
`sudo dexgram-vpn status` and repeat the DNS and HTTPS checks.

**Debian and Ubuntu** use systemd to enable the service.

```sh
sudo systemctl enable dexgram-vpn.service
```

For updates, verify and install the new `.deb` with APT. An active VPN
keeps running until you restart it with `sudo systemctl restart dexgram-vpn`.
See [upgrade and removal](docs/debian.md#upgrade-or-remove).

**NixOS** uses `autoStart = true;` in `services.dexgram-vpn`. Apply changes
with `sudo nixos-rebuild switch`. If you pinned a revision, update `rev`
before rebuilding. The stable release import follows GitHub on rebuild,
subject to [Nix's one-hour default cache](https://nix.dev/manual/nix/stable/language/builtins.html#builtins-fetchTarball).
To check immediately, run `sudo nixos-rebuild switch --option tarball-ttl 0`.

## Switch countries or servers

With a system profile, `sudo dexgram-vpn connect` starts the service or
shows the current connection. This example lists servers in Austria,
switches to one of them and checks the connection.

```sh
sudo dexgram-vpn list AT
sudo dexgram-vpn connect AT
sudo dexgram-vpn status
```

`sudo dexgram-vpn connect --country AT` is equivalent. You can also pass
a city or a server domain from `list` directly. Replace `vpn.example.org`
with the exact domain of your server. Choose one command.

```sh
sudo dexgram-vpn connect Vienna
sudo dexgram-vpn connect Silicon Valley
sudo dexgram-vpn connect vpn.example.org
sudo dexgram-vpn connect AT --city "Vienna"
```

Both `connect Silicon Valley` and `connect "Silicon Valley"` select the
same city. Two letters select a country. A single word containing a dot
selects a server. Use `--city "CITY_NAME"` or `--server SERVER_DOMAIN`
to make the choice explicit. The same syntax works with a personal profile.

The client chooses the least loaded eligible server matching your filters.
The running service checks the destination against its cached server list
before restarting, then fetches fresh loads. The new selection replaces
the old filters and persists across reboots. You can
[switch destinations](docs/systemd.md#change-the-destination) without
running `login` again.

## Read JSON from the CLI

Run `dexgram-vpn json` to see examples without signing in. For scripts
and desktop applications, use `--json` on `list` (also called `servers`)
or `status`. The default table and status text are unchanged.

```sh
dexgram-vpn list --personal --json
dexgram-vpn list FR --json
dexgram-vpn status --json
sudo dexgram-vpn status --json
```

Each successful query writes one versioned JSON document to stdout.
Diagnostics go to stderr. For `list --json`, sign in first or pass the
account through `--account-stdin`. A missing account never triggers a
terminal prompt in this mode.

`status --json` checks the effective Linux user's connection. Use the
last command for the system service. A disconnected client returns
`{"version":1,"state":"disconnected"}` with exit code 0. If the running
VPN cannot supply a reliable status, the CLI reports `unavailable` and
exits with code 1. See the [JSON contract](docs/cli-json.md) for all
states, fields and exit codes.

## Exclude an application

> [!WARNING]
> **Experimental since 0.1.3.** Update both the launcher and the running
> VPN service before testing. Excluded applications expose your
> **direct IP address** to the sites they contact.

With a protected TUN connected, run `dexgram-vpn-exclude` from a local
login **without sudo**. Start with `--check`. It checks the kernel network
class, firewall and local routes without contacting an IP checker.

```sh
dexgram-vpn-exclude --check
```

Only application exclusions require the Linux `net_cls` controller
(`CONFIG_CGROUP_NET_CLASSID=y` and cgroup v1 enabled for `net_cls`).
If it is missing or disabled, the launcher explains the requirement and
stops before starting the program. The VPN itself still works. See the
[kernel checks](docs/firewall.md#application-exclusions) and
[Debian and Ubuntu notes](docs/debian.md#excluding-an-application).

Run any new command with its usual arguments. For example, choose one
of these browsers after closing existing instances and background processes.

```sh
dexgram-vpn-exclude brave
dexgram-vpn-exclude firefox --no-remote -P
```

The kernel passes the network class to child processes even if the desktop
moves them into a new systemd scope. Other applications of the same user
keep using the VPN. An existing browser window, an external proxy or a
service started separately can still make connections through the VPN.
Close all excluded processes to end the exception. Start the application
normally to use the VPN again.

To compare IPv4 addresses, these optional requests share both exit addresses
with the same external IP checker. The second request should show your
Internet provider's address.

```sh
curl -q -4fsS --noproxy '*' --max-time 10 https://api.ipify.org && echo
dexgram-vpn-exclude curl -q -4fsS --noproxy '*' --max-time 10 https://api.ipify.org && echo
```

System DNS keeps using the tunnel. A browser's own DNS over HTTPS can
travel directly. An explicit application proxy still applies. See the
[requirements and limits](docs/firewall.md#application-exclusions) before
relying on this feature.

## Save your account

`login` verifies your account without registering a device. Choose the
profile that matches how you plan to connect.

| Command | Configuration file | Account storage |
| --- | --- | --- |
| `dexgram-vpn login` | `~/.config/dexgram-vpn/config.toml` | Linux keyring. The file holds a reference. |
| `dexgram-vpn login --file` | `~/.config/dexgram-vpn/config.toml` | Plain text, readable only by your user |
| `sudo dexgram-vpn login --system` | `/etc/dexgram-vpn/config.toml` | Plain text, readable only by root |

The account number grants access to your account. Profiles use mode `0600`
in private directories (`0700`). An absolute `XDG_CONFIG_HOME` replaces
`~/.config`. The CLI prints the effective path on login.

- Personal keyring login needs `secret-tool` and an unlocked Secret Service
  session. Debian and Ubuntu provide `secret-tool` in `libsecret-tools`.
  On NixOS, add `pkgs.libsecret` to your system packages or use
  `nix-build --arg withKeyring true` for a local build. Each keyring
  operation has a one-minute timeout. A concurrent edit can cancel a
  profile change. Check the current profile before retrying.
- `list` and `connect` use the personal profile as a regular user. As root,
  they use the system profile when present. Add `--system` to require it
  or `--personal` to use your own profile under `sudo`.
- `check` uses the personal account. For one invocation of `list`, `check`
  or `connect`, `--account-stdin` reads the number from a pipe. Keep the
  number out of command-line arguments and shell history.
- `dexgram-vpn logout` removes the personal login and its keyring entry.
  It leaves the active connection, system profile and device ID intact.

## Use a local SOCKS5 proxy

Run as your regular user and keep the terminal open.

```sh
dexgram-vpn connect FR
```

Configure your application to use **`socks5h://127.0.0.1:1080`** so
hostname lookups also go through the proxy. Other applications keep their
usual network settings. Other local users can also access the proxy.

If you started the proxy with a saved account, run `dexgram-vpn connect AT`
in another terminal as the same user to switch for this session. Stop with
Ctrl+C or `dexgram-vpn disconnect`.

During recovery, `dexgram-vpn status` reports reconnection and then traffic
verification. The proxy must pass a fresh `/health` check before the CLI
reports it connected again. This check uses the existing VPN credentials.

### Choose a server

Run `dexgram-vpn list --country FR` to see available servers in France.
Choose one of these commands to connect by city.

```sh
dexgram-vpn connect Paris
dexgram-vpn connect FR --city Paris --port 1081
```

Use `--ipv4-only` to reach a server over IPv4. The exit can still use IPv6.
If the initial gateway probe fails, `check` and SOCKS5 `connect` can try
one other matching server in the same country. Pinning a server by domain
or with `--server` disables this fallback. TUN does not use it.

## Kill switch and recovery

Protected TUN uses nftables before API authentication. Private LAN traffic
is allowed by default. A clean disconnect restores direct access unless
[lockdown](docs/firewall.md#lockdown) is enabled. SOCKS5 and `check`
never install firewall rules.

To run TUN in the foreground with a personal account, stop the system
service first. Use a local console. Add `--block-lan` to restrict LAN access.

```sh
sudo dexgram-vpn firewall check &&
sudo dexgram-vpn connect --personal FR --tun
```

Stop the foreground tunnel with Ctrl+C or `sudo dexgram-vpn disconnect`.
If Internet access stays blocked, inspect the connection and firewall.

```sh
sudo dexgram-vpn status
sudo dexgram-vpn firewall status
sudo dexgram-vpn lockdown-mode get
```

Reconnect to resume protected traffic. To deliberately restore direct
Internet access, stop the service and any foreground tunnel first. With
lockdown off and `dexgram0` gone, run `sudo dexgram-vpn firewall release`.
Review [recovery after a failure](docs/firewall.md#recover-after-a-failure)
before changing lockdown or removing the package.

## Device identity and privacy

- Keep `~/.local/state/dexgram-vpn/device-id` for personal connections and
  `/var/lib/dexgram-vpn/device-id` for the service. Deleting the UUID can
  register another device. An absolute `XDG_STATE_HOME` replaces `~/.local/state`.
- `sudo dexgram-vpn login --system` can [reuse your personal device ID](docs/systemd.md#2-reuse-an-existing-device)
  if there is no system ID yet. Under `sudo` a helper reads personal files
  as the original user. A direct root login has its own personal profile.
- `list` and `login` never request VPN credentials. `check`, `connect` and
  `service` register or update the device. The client closes its API session
  before starting TrustTunnel. The session token and VPN credentials stay
  in memory. TrustTunnel reads its configuration from a sealed memory file
  and connects over HTTP/2 with server certificate verification.
- Profiles omit the backend URL. A [custom test API](docs/troubleshooting.md#test-api-behavior-locally)
  uses an `api_id` fingerprint so saved credentials stay tied to their origin.
- Local control commands use a Unix socket with user ID checks. `status`
  reports local state and can warn about LAN-only DNS. It does not probe
  connectivity or confirm the exit country.

## Rust workspace

The [workspace](Cargo.toml) builds three independent command-line clients.
Each includes the [portable core](crates/dexgram-core) for account and device
validation, API sessions, server selection and VPN credentials. The
[session tests](crates/dexgram-core/tests/session.rs) run without a network.

- [`dexgram-cli`](crates/dexgram-cli) builds the Linux commands
  `dexgram-vpn` and `dexgram-vpn-exclude`. It owns Linux profiles, systemd,
  DNS, the firewall and its original TrustTunnel supervisor.
- [`dexgram-cli-windows`](crates/dexgram-cli-windows) and
  [`dexgram-cli-macos`](crates/dexgram-cli-macos) each build a standalone
  CLI with native credential storage, state paths, signal handling and
  engine launch settings.
- [`dexgram-cli-support`](crates/dexgram-cli-support) shares HTTPS transport,
  account input, API origin binding, destination syntax, JSON v1 and TrustTunnel TOML.
  The Windows and macOS builds enable the optional native SOCKS5 and TUN
  supervisor. The Linux package leaves that feature off.

See the [architecture](docs/architecture.md) for the connection lifecycle
and the planned Iced GUI integration. Each CLI works without a GUI.

## Build and test

Use the [native build instructions](docs/native-cli.md#build-and-test-from-source)
for Windows and macOS. Run the following workspace checks on Linux.

See [Rust best practices](docs/rust-best-practices.md) for guidance on
error handling, regression tests and code review.

### Try the CLI from a local checkout

Building from source requires Rust and Cargo **1.88 or newer**, a C compiler
and a linker. With `rustup`, the first Cargo command in this workspace
installs Rust 1.88.0, rustfmt and Clippy as specified in
[`rust-toolchain.toml`](rust-toolchain.toml). The Debian package runs
without a Rust installation.

The helper downloads [TrustTunnel Client 1.3.0](https://github.com/TrustTunnel/TrustTunnelClient/releases/tag/v1.3.0),
verifies the archive checksum and extracts the engine and license under
`target/libexec/dexgram-vpn/`.

```sh
cargo build --locked --release -p dexgram-cli
./scripts/fetch-engine
./target/release/dexgram-vpn check FR
```

Regular users can also supply `trusttunnel_client` on `PATH`. As root the
CLI only searches the bundled location, the engine path set at build time
and `/opt/trusttunnel_client/`. It ignores `PATH` and `HOME` for engine
discovery. Use `--client PATH` to select an engine you trust explicitly.
On NixOS, `nix-build` provides both executables. Run
`./result/bin/dexgram-vpn check FR` or use
`nix-shell --run 'cargo run --locked -- check FR'`.

### Run the tests

```sh
cargo fmt --all -- --check
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
```

To test just the shared library, run `cargo test --locked -p dexgram-core`.
After fetching the engine, run `cargo test --locked --workspace -- --include-ignored`
to include the engine and local socket tests. Set `TRUSTTUNNEL_TEST_CLIENT`
to use another engine. See the [firewall test checklist](docs/firewall.md#verify-the-target-host)
for isolated kernel tests and checks on a real machine.

### Build a Debian package

Run `./scripts/build-deb` to package the current checkout. It builds
natively on Debian and uses rootless Podman on NixOS. If the host Rust
toolchain is too old, [build with Podman](docs/releasing.md#test-a-local-debian-build)
using `./scripts/build-deb --podman`. The `.deb` and
checksum appear in `target/dist/`. Pushing a new [stable tag](docs/releasing.md#publish-from-a-tag)
automatically publishes the Debian package, NixOS source archive and
their SHA-256 checksums. RPM packaging is planned.

## Troubleshooting

See [common errors](docs/troubleshooting.md) for login, connectivity and
DNS problems. The [systemd guide](docs/systemd.md) covers service profiles,
logs, custom DNS and startup errors such as `78/CONFIG`. Keep account
numbers, profiles and raw logs private.

## License

[Apache License 2.0](LICENSE), the same license as
[TrustTunnel Client](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/LICENSE).
Linux uses the official engine as a separate executable. The Windows and
macOS test bundles include a [modified build](packaging/trusttunnel/NOTICE.txt)
of the same engine with its license and change notice.

The Windows x64 bundle also ships the unmodified, signed `wintun.dll` from
[Wintun 0.14.1](https://www.wintun.net/). WireGuard LLC's separate Prebuilt
Binaries License applies to this DLL. Read `Wintun-LICENSE.txt` in the
bundle before redistributing it. macOS supplies its own utun interface.
