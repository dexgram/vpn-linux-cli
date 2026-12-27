# Build and release DexGram VPN

## Test a local Debian build

Run `./scripts/build-deb` from the repository root to package the current
working tree, including uncommitted changes. It writes the `.deb` and its
`.sha256` file to `target/dist/`. This command does not create a commit,
a tag or a release. The amd64 build has been tested on Debian 13. The
arm64 path still needs testing.

### From NixOS

With rootless Podman configured, run the following as your regular user.

```sh
./scripts/build-deb
```

On NixOS, or if `dpkg` is missing, the script builds in a temporary
Debian 13 container. Use `./scripts/build-deb --podman` to select this
mode explicitly on any supported Linux host. The container receives a
copy of the build inputs and any cached TrustTunnel archive for your CPU.
It needs network access to install build tools and fetch Cargo dependencies.

If Podman is unavailable, enable `virtualisation.podman.enable = true;`
in your NixOS configuration and rebuild. Installing `dpkg` alone in a
Nix shell does not supply the Debian library database or linker environment.

### From Debian 13

Install the prerequisites once, then build as your regular user. The
build host determines the minimum glibc version of the binary.

```sh
sudo apt install build-essential dpkg-dev ca-certificates cargo curl rustc xz-utils
./scripts/build-deb
```

The builder runs the Rust tests with `Cargo.lock`, verifies the pinned
TrustTunnel archive and runs the engine configuration test.
It packages both DexGram commands, TrustTunnel, licenses, systemd units, an example
profile and installation instructions. `dpkg-shlibdeps` calculates shared
library dependencies. The build runs `tests/deb.sh` against the extracted
package before writing the `.deb` and its `.sha256` file to `target/dist/`.
No root access is needed for the build.

For a native offline build, cache dependencies with `cargo fetch --locked`
and the official engine with `./scripts/fetch-engine` while online.
Run `CARGO_NET_OFFLINE=true ./scripts/build-deb` to use those caches.
If the engine archive is unavailable, `./scripts/build-deb --external-engine`
produces a separate, lower-versioned local test package. Follow the
[external engine instructions](debian.md#only-for-a-package-with-external-in-its-name)
before connecting. The release builder always uses the bundled package.

## Prepare a release

1. Match the version in `Cargo.toml`, `Cargo.lock` and
   `packaging/debian/changelog`. The Debian revision follows a hyphen,
   for example `0.1.0-1`. Add notes in `docs/releases/vX.Y.Z.md`.
2. Commit the changes. The release builder exports `HEAD`, so local
   edits and ignored files stay out of the release.
3. Run **one** of the commands below. Each one writes its assets to
   `target/dist/vX.Y.Z/`. The full builds run the Rust tests and package
   checks. The NixOS-only build requires Git, Bash, tar and gzip.

```sh
# On Debian 13
./scripts/build-release

# On NixOS with rootless Podman already configured
./scripts/build-release --podman

# Just the NixOS source asset from the current commit
./scripts/build-release --nixos-only
```

The Podman build uses `docker.io/library/debian:13-slim`. Only a temporary
copy of tracked sources and cached TrustTunnel archives is mounted. The
container needs network access to Debian, Cargo and GitHub. All three builds
produce `dexgram-vpn-nixos.tar.gz` and a checksum. Keep this asset name
unchanged for [NixOS users tracking releases](../README.md#follow-stable-releases-on-nixos).
GitHub's automatic source archives have different names.

Before publishing, verify the checksums in the output directory and test
the [installation](debian.md) and [firewall behaviour](firewall.md)
on a disposable system. NixOS users can build the source archive locally.

```sh
cd target/dist/v0.1.0
sha256sum -c ./*.sha256
nix-build --expr 'import (builtins.fetchTarball ("file://" + toString ./dexgram-vpn-nixos.tar.gz)) {}'
```

## Create a GitHub draft

Push the release commit to `main`. Use an authenticated GitHub CLI with
release write access. From the repository root, add `--draft` to the
appropriate build command, for example on a NixOS host with Podman.

```sh
nix-shell -p gh --run 'gh auth status && ./scripts/build-release --podman --draft'
```

The script checks that `HEAD` matches `dexgram/vpn-linux-cli` on GitHub
and refuses an existing version tag. It [creates a draft](https://cli.github.com/manual/gh_release_create)
targeting the full commit SHA, with the committed notes and only the
assets built in that invocation. Review the files on GitHub, then publish
the release. Choose **Set as the latest release** for a stable version.
A draft or prerelease does not advance the NixOS latest-release URL.

After publication, check that the latest asset matches the local archive
from the same build. Run this from the repository root for `v0.1.0`.

```sh
curl -fsSL https://github.com/dexgram/vpn-linux-cli/releases/latest/download/dexgram-vpn-nixos.tar.gz |
  cmp - target/dist/v0.1.0/dexgram-vpn-nixos.tar.gz
```
