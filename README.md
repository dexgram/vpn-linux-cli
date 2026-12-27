# dexgram-vpn

A Rust command-line client for DexGram VPN on Linux. Use a
local SOCKS5 proxy, route traffic through a TUN interface, or keep the VPN
running as a [systemd service](docs/systemd.md). The official
[TrustTunnel client](https://github.com/TrustTunnel/TrustTunnelClient) runs
the tunnel.

**NixOS is the first distribution tested with a live VPN connection.**
The Debian package is experimental. Live Debian and Ubuntu connections,
firewall recovery and boot behaviour still need testing. RPM packaging
is planned.

- [Install the system VPN on NixOS](#install-the-system-vpn-on-nixos) to route the whole machine through the VPN.
- [Follow stable NixOS releases](#follow-stable-releases-on-nixos) without editing a commit hash every time.
- [Test the Debian package](docs/debian.md) on Debian 13 or Ubuntu 24.04.
- [Switch countries or servers](#switch-countries-or-servers) using your saved system account.
- [Try the CLI from a local checkout](#try-the-cli-from-a-local-checkout) to test a SOCKS5 proxy without changing system routes.
- [Save your account](#save-your-account) to choose between a personal profile and the system service.

## Install the system VPN on NixOS

You need an active DexGram VPN subscription and an x86_64 or aarch64 Linux
machine. The [NixOS module](nixos-module.nix) installs the CLI, TrustTunnel,
the network tools and both systemd units. You can use a standard
`/etc/nixos/configuration.nix` without flakes or a source checkout.

Already installed and seeing `78/CONFIG` because the service profile is
missing? [Check your CLI version and create the profile](docs/systemd.md#3-install-on-nixos).

### 1. Import a specific revision

For reproducible builds, pin a commit using the steps below. To track
published versions, use the [release import](#follow-stable-releases-on-nixos)
instead. Use only one import and keep the same service settings.

Get the current commit on `main`. Copy the 40-character hash from the first
column. You can also choose a commit you reviewed on [GitHub](https://github.com/dexgram/vpn-linux-cli/commits/main/).

```sh
nix-shell -p git --run 'git ls-remote https://github.com/dexgram/vpn-linux-cli.git refs/heads/main'
```

Run `sudoedit /etc/nixos/configuration.nix`. **Inside your existing `imports = [ ... ];`
list**, add this entry and replace `PASTE_COMMIT_HERE` with the hash. Keep the
other imports. Nix [fetches the pinned source](https://nix.dev/manual/nix/stable/language/builtins.html#builtins-fetchGit)
into the Nix store.

```nix
# DexGram VPN
(let
  dexgram = builtins.fetchGit {
    url = "https://github.com/dexgram/vpn-linux-cli.git";
    ref = "main";
    rev = "PASTE_COMMIT_HERE";
  };
in "${dexgram.outPath}/nixos-module.nix")
```

**Outside the list**, at the same level as `imports`, add the service
settings. Start manually the first time so you can set up your account.

> [!IMPORTANT]
> **Enable `systemd-resolved` for automatic DNS in TUN mode.** Put
> `services.resolved.enable = true;` alongside `services.dexgram-vpn`.
> Declare it only once. TrustTunnel registers its DNS servers on `dexgram0`.
> If your system keeps using a LAN router for DNS, the kill switch blocks
> those queries and websites can fail to load even when the VPN says `Connected`.
> In `/etc/dexgram-vpn/config.toml`, leave `upstreams = []` under `[dns]`
> to use the VPN defaults.

```nix
# DexGram VPN
services.resolved.enable = true;
services.dexgram-vpn = {
  enable = true;
  autoStart = false;
};
```

[Apply the configuration](https://nixos.org/manual/nixos/stable/#sec-changing-config)
and verify that the installed CLI offers `--system`.

```sh
sudo nixos-rebuild switch
systemctl is-active systemd-resolved
dexgram-vpn connect --help
```

**Already connected when you enabled the resolver?** Once the rebuild
finishes and the resolver is active, run `sudo systemctl restart dexgram-vpn`
to register the tunnel DNS settings. Skip the login step and
[verify DNS and HTTPS](#verify-dns-and-https). If DNS prevents the rebuild
from downloading files, follow [DNS recovery on NixOS](docs/troubleshooting.md#recover-dns-on-nixos).

### 2. Sign in once

```sh
sudo dexgram-vpn login --system --country FR
```

Enter your 16-digit account number at the hidden prompt. Replace `FR` with
another country code or omit `--country FR` for automatic server selection
on a new profile. The command creates `/etc/dexgram-vpn/config.toml` for
root, with TUN mode and the system kill switch enabled. **Keep the account
number out of `configuration.nix`, Git and the Nix store.**

If you already use the CLI on this machine, run the command with `sudo` from
your usual account to reuse your device ID. An existing system ID always
takes priority. Later logins preserve the service settings unless you
explicitly change the country.

### 3. Check and start the VPN

**Use a local terminal for the first connection.** Stop any other VPN first.
TUN changes system routes and DNS and can interrupt SSH. The kill switch
can block Internet access if the connection fails.

```sh
sudo dexgram-vpn service --check-config &&
sudo dexgram-vpn firewall check &&
sudo dexgram-vpn connect
```

Look for `Connected to` and `system kill switch on`.

#### Verify DNS and HTTPS

Check the [tunnel DNS settings](docs/firewall.md#dns), resolve a hostname
and make an HTTPS request.

```sh
resolvectl status dexgram0
getent ahostsv4 www.debian.org
curl -fsS --max-time 15 -o /dev/null -w 'HTTP %{http_code}\n' https://www.debian.org/
```

Look for the `~.` routing domain on `dexgram0`, an IP address from `getent`
and a successful response such as `HTTP 200` from `curl`. These checks test
DNS and web access. They do not verify the VPN exit country.

- **`Name or service not known`** indicates a name lookup failure.
  Follow [DNS recovery on NixOS](docs/troubleshooting.md#recover-dns-on-nixos).
- **`ping` shows an IP address but gets no replies.** The name resolved.
  [TrustTunnel's ICMP forwarding](https://github.com/TrustTunnel/TrustTunnel/blob/master/CONFIGURATION.md#icmp-settings)
  is optional on the VPN server, and the destination can also ignore echo
  requests. HTTPS can work normally in either case. Keep the kill switch on.

To stop the service, run `sudo systemctl stop dexgram-vpn`. If a failed
connection left Internet access blocked, see [recovery](docs/firewall.md#recover-after-a-failure).

### Switch countries or servers

After `login --system`, use `connect` to start the service or change its
destination. For example, to switch to Austria and check the connection, run

```sh
sudo dexgram-vpn connect AT
sudo dexgram-vpn status
```

`connect --country AT` is equivalent. To pick an exact server, run
`sudo dexgram-vpn list AT` and replace `SERVER_DOMAIN` below with a domain
from the list.

```sh
sudo dexgram-vpn connect --server SERVER_DOMAIN
```

While the service is running, `list` shows the servers and loads from its
last connection. `connect` checks your destination against the same list,
so changing servers works even if the current tunnel cannot reach the API.
The new connection still needs to reach DexGram to sign in and fetch the
latest servers and loads.

The service saves the new selection for the next boot. Each destination
replaces the previous country, city and server filters together. Running
`sudo dexgram-vpn connect` without a destination keeps the saved selection.
You can omit `sudo` in a root shell. No new login or NixOS rebuild is
needed to change servers once this version is installed.

### 4. Start at boot and update

Once the VPN works, change `autoStart = false;` to `autoStart = true;` and
run `sudo nixos-rebuild switch` again. After reboot, check the connection
with `sudo dexgram-vpn status`.

To upgrade a pinned installation, replace `rev` with a newer commit from
step 1 and rebuild. If `dexgram-vpn connect --help` lacks `--system`,
check which revision you pinned.
For logs, custom DNS, SOCKS mode or a manual profile, see the [service guide](docs/systemd.md).

### Follow stable releases on NixOS

Wait until a [published, stable release](https://github.com/dexgram/vpn-linux-cli/releases)
contains `dexgram-vpn-nixos.tar.gz`. GitHub excludes drafts and prereleases
from [the latest release](https://docs.github.com/en/rest/releases/releases#get-the-latest-release).
In your existing `imports` list, replace the entire DexGram entry from
step 1 with the following expression.

```nix
# DexGram VPN
(let
  dexgram = builtins.fetchTarball
    "https://github.com/dexgram/vpn-linux-cli/releases/latest/download/dexgram-vpn-nixos.tar.gz";
in "${dexgram}/nixos-module.nix")
```

If `dexgram` is already defined in your top-level `let`, replace its
`builtins.fetchGit` definition there and use
`"${dexgram}/nixos-module.nix"` in `imports`. The tarball function returns
a path directly, so drop `.outPath`. Keep `services.resolved.enable` and
the existing `services.dexgram-vpn` settings.

This follows the [latest release asset](https://docs.github.com/en/repositories/releasing-projects-on-github/linking-to-releases)
when Nix evaluates the system configuration. There is no background updater.
Run `sudo nixos-rebuild switch` as usual. Nix normally
[caches fetched archives for one hour](https://nix.dev/manual/nix/stable/language/builtins.html#builtins-fetchTarball).
To check immediately after publication, run
`sudo nixos-rebuild switch --option tarball-ttl 0`.

The moving URL has no pinned hash. You trust each future release to
provide code for your system configuration, and the same configuration
can build different versions. For a reproducible installation or a rollback,
use a reviewed revision from step 1. No archive needs to be unpacked in
`/etc/nixos`.

## Try the CLI from a local checkout

From the repository root on NixOS, [build the local source](https://nix.dev/manual/nix/stable/command-ref/nix-build.html)
and try a foreground connection. This also works for changes you have yet
to publish. The `result` link points to the local build.

```sh
nix-build
./result/bin/dexgram-vpn list FR
./result/bin/dexgram-vpn check FR
./result/bin/dexgram-vpn connect FR
```

Enter your 16-digit account number at the hidden prompt. Spaces and hyphens
are accepted. To save it between commands, see [Save your account](#save-your-account).

`check` waits for TrustTunnel to confirm the connection, requests `/health`
through the proxy and exits. `connect` keeps the proxy running in the foreground.
Configure your application to use **`socks5h://127.0.0.1:1080`** so it sends
DNS lookups through the proxy. Other applications keep their usual network
settings. Other users on the same machine can also reach the local proxy.

Press **Ctrl+C** to disconnect, or run these commands from another terminal
as the same Linux user.

```sh
./result/bin/dexgram-vpn status
./result/bin/dexgram-vpn disconnect
```

To try the client in a temporary development shell, run
`nix-shell --run 'cargo run --locked -- check FR'`. Both Nix expressions
provide [TrustTunnel Client 1.3.0](https://github.com/TrustTunnel/TrustTunnelClient/releases/tag/v1.3.0)
using [upstream archive checksums](https://github.com/TrustTunnel/TrustTunnelNix/blob/3a2c2fe9d276cf008793972c555cc36a456ff496/pkgs/trusttunnel-client.nix).

## Save your account

`login` verifies the account without registering a VPN device. The examples
below use the installed CLI. For a local build, use `./result/bin/dexgram-vpn`
in place of `dexgram-vpn`.

| Command | Profile | Where the account number is stored |
| --- | --- | --- |
| `dexgram-vpn login` | `~/.config/dexgram-vpn/config.toml` | Linux keyring. The file holds a reference. |
| `dexgram-vpn login --file` | `~/.config/dexgram-vpn/config.toml` | Plain text, readable only by your user |
| `sudo dexgram-vpn login --system` | `/etc/dexgram-vpn/config.toml` | Plain text, readable only by root |

The keyring requires `secret-tool` and an unlocked Secret Service session.
On NixOS, run `nix-build --arg withKeyring true` to include `secret-tool`.
Keep that option on subsequent builds if the tool is missing from `PATH`.
A keyring failure stops the command. Use `login --file` for personal use
without a keyring. The system service only needs `login --system`.

**Your account number grants access to your account.** Both profiles use
mode `0600` inside a private directory (mode `0700`). An absolute
`XDG_CONFIG_HOME` replaces `~/.config` for personal profiles. The CLI
prints the effective path when you sign in.

- `list` and `connect` use the personal account when run as your usual user.
  As root, they use the system profile when it exists. Add `--personal` to
  use the personal profile under `sudo`, or `--system` to require the service
  profile. Put these options after the command, as in `sudo dexgram-vpn connect --system AT`.
- `check` uses your personal account. For a single invocation of `list`,
  `check` or `connect`, `--account-stdin` reads a number from a pipe and
  bypasses both saved profiles. Never put the number in command-line arguments.
- `logout` removes the personal profile and its keyring entry. The current
  connection, device ID and system service stay intact.
- Profiles contain no backend URL. The built-in API needs no extra field.
  Profiles for a custom test API store an `api_id` fingerprint. A saved
  account is only sent to its original API. Older profiles are migrated
  automatically when read with the matching API.

## Choose a server

These examples use a personal profile and assume `dexgram-vpn` is on `PATH`.
After `nix-build` you can run `export PATH="$PWD/result/bin:$PATH"` in your shell.

```sh
dexgram-vpn list
dexgram-vpn list --country FR
dexgram-vpn connect FR --city Paris --port 1081
dexgram-vpn check --server SERVER_DOMAIN --ipv4-only
```

Replace `SERVER_DOMAIN` with a domain from `list`. Filters are combined.
The client selects the least loaded matching server available to your plan.
`--ipv4-only` limits the addresses used to reach the server. The VPN exit
can still use IPv6.

If you started the proxy with a saved account, leave the original terminal
open. Run `dexgram-vpn connect AT` in a second terminal as the same user.
The first process checks its in-memory server list, then reconnects using the same
port and network settings. Check progress with `dexgram-vpn status`. Personal
switches only affect the current session. If the first process predates this
feature, stop it and start it once with the updated CLI.

If the initial gateway probe fails, `check` and SOCKS5 `connect` can try one
different host in the same country, subject to all filters and the same plan.
Both attempts share one device registration. A pinned `--server`, TUN mode,
a rejected certificate or credentials, or an already established session
disable this fallback.

## Route system traffic

**Use a local console.** TUN mode changes routes, DNS and firewall rules.
It can disconnect SSH and block container traffic. Test the proxy first.
The default TUN setup requires root, `/dev/net/tun`, `ip` and `nft` with
JSON support. The Nix build supplies the tools. The first command checks the
firewall without applying rules. Stop the system service before testing a
foreground TUN connection with `--personal`.

```sh
sudo ./result/bin/dexgram-vpn firewall check
sudo ./result/bin/dexgram-vpn connect --personal FR --tun
```

The system kill switch starts before API authentication. It blocks direct
Internet access across failures and route changes. Private LAN access is
allowed by default. Add `--block-lan` to restrict it. The SOCKS5 proxy and
`check` never install system rules.

Use the following commands in another terminal.

```sh
sudo ./result/bin/dexgram-vpn status
sudo ./result/bin/dexgram-vpn firewall status
sudo ./result/bin/dexgram-vpn disconnect
```

A clean disconnect releases the firewall unless lockdown is on. **After a
failed connection, Internet access can stay blocked.** Reconnect or run
`sudo ./result/bin/dexgram-vpn firewall release` when no TUN is running.
Use `lockdown-mode set on` to keep blocking even after disconnect.
See the [firewall and DNS guide](docs/firewall.md) for exceptions, boot
protection, DNS selection, lockdown recovery and isolated tests.

For unattended use, follow the [systemd and NixOS guide](docs/systemd.md).
The service reads `/etc/dexgram-vpn/config.toml` without a prompt or keyring.

## Device identity and privacy

- The CLI reuses a UUID v4 in `~/.local/state/dexgram-vpn/device-id`. An
  absolute `XDG_STATE_HOME` replaces `~/.local/state`. Keep this file when
  upgrading. Removing it creates a new device on the next VPN connection.
- The service keeps its ID in `/var/lib/dexgram-vpn/device-id`. If it is
  missing, `sudo dexgram-vpn login --system` copies an existing ID from the
  calling user. If neither ID exists, the first service connection creates one.
- Under `sudo`, a separate process reads the personal profile and device ID
  as the original user. If you customized the XDG directories, use
  `sudo --preserve-env=XDG_CONFIG_HOME,XDG_STATE_HOME`. A direct root login
  has its own personal profile.
- `list` and `login` never request VPN credentials. `check`, `connect` and
  `service` register or update the device through `/v1/vpn/token`. The client
  closes its API session before starting the engine. It does not rotate or
  revoke shared VPN credentials.
- The API session token and VPN credentials stay in memory. The engine reads
  its generated configuration through a sealed Linux memory file. It uses
  HTTP/2 with server certificate verification.
- `status`, `disconnect`, the service's server list and foreground destination
  changes use a local Unix socket with peer UID checks. A change request
  sends only location filters and whether TUN is required. The running
  process reads the saved account. Server lists stay in memory.
  Status shows the most recent local connection state. For a protected
  TUN it also warns when `/etc/resolv.conf` lists only LAN nameservers.
  It does not probe the network or verify DNS answers or the exit country.

## Build and test

To [build a Debian package](docs/releasing.md#test-a-local-debian-build)
from your current checkout, run `./scripts/build-deb`. On NixOS it uses
rootless Podman to run the Debian tools. The package and checksum land in
`target/dist/`. The [release guide](docs/releasing.md) also covers building
from a commit and creating a GitHub draft.

Building the CLI requires Rust and Cargo 1.85 or newer, a C compiler and a
linker. The offline tests use fake credentials, a simulated keyring and local
processes. Cargo needs the locked dependencies in its cache for offline builds.

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release
```

To run the tunnel from a source build, provide `trusttunnel_client` on `PATH`
or via `--client PATH`. The client also looks under `/opt/trusttunnel_client/`
and `~/.local/opt/trusttunnel_client/`. Alternatively, the helper script
downloads the official archive, verifies its SHA-256 checksum and installs the
engine and its license in `target/libexec/dexgram-vpn/`.

```sh
./scripts/fetch-engine
./target/release/dexgram-vpn check FR
```

The optional tests need the official engine and permission to use loopback
TCP and Unix sockets. They require neither a live account nor a TUN interface.

```sh
nix-shell --run 'cargo test --locked -- --include-ignored'
```

Outside Nix, after running `./scripts/fetch-engine`, use
`cargo test --locked -- --include-ignored`. Set `TRUSTTUNNEL_TEST_CLIENT` to
test a different engine binary.

See [Troubleshooting](docs/troubleshooting.md) for connection diagnostics and
local API testing.

## License

[Apache License 2.0](LICENSE), the same license as
[TrustTunnel Client](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/LICENSE).
The official engine is a separate executable distributed under its own license.
