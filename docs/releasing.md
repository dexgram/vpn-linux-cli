# Build and release DexGram VPN

**Pushing a new stable version tag publishes a GitHub Release automatically.**
Use an alpha or beta tag for [test bundles](native-cli.md#try-a-test-bundle)
and [desktop installers](native-desktop.md#install).
Branch pushes and pull requests do not start builds.

## Test a local Debian build

Run `./scripts/build-deb` from the repository root to package the current
working tree, including uncommitted changes. It writes the `.deb` and its
`.sha256` file to `target/dist/`. This command does not create a commit,
a tag or a release. The amd64 build has been tested on Debian 13. The
arm64 path still needs testing.

Each invocation builds one package. Run both commands to prepare both
variants locally. They can share the output directory.

| Command | Debian package | Contents |
|---|---|---|
| `./scripts/build-deb` | `dexgram-vpn` | [Linux desktop](desktop.md), CLI, launcher, panel icon and disabled desktop socket |
| `./scripts/build-deb --cli-only` | `dexgram-vpn-cli` | CLI without the GUI or its graphical dependencies |

Both include TrustTunnel, `dexgram-vpn-exclude` and the VPN systemd units.
Install [one variant at a time](debian.md#choose-a-package).
The previous `--with-gui` option still selects the default build. Both
variants support `--podman`.

The workspace requires Rust and Cargo 1.88 or newer. The release workflow
and Podman install Debian's `rustup` package. Both read
[`rust-toolchain.toml`](../rust-toolchain.toml) from the source tree to
select Rust 1.88.0 with rustfmt and Clippy. To build without changing your
host toolchain, run `./scripts/build-deb --podman` with rootless Podman.

### From NixOS

With rootless Podman configured, run the following as your regular user.

```sh
./scripts/build-deb
```

On NixOS, or if `dpkg` is missing, the script builds in a temporary
Debian 13 container. Use `./scripts/build-deb --podman` to select this
mode explicitly on any supported Linux host. The container receives a
copy of the build inputs and any cached TrustTunnel archive for your CPU.
It needs network access to install build tools, download the Rust toolchain
and fetch Cargo dependencies.

If Podman is unavailable, enable `virtualisation.podman.enable = true;`
in your NixOS configuration and rebuild. Installing `dpkg` alone in a
Nix shell does not supply the Debian library database or linker environment.

### From Debian 13

The stock Debian 13 `rustc` and `cargo` packages are too old for this
workspace. On a fresh build host, install the prerequisites below.
Debian's `rustup` package conflicts with its `rustc` and `cargo` packages.
If you already use rustup or have a compatible toolchain, leave `rustup`
out of the APT command. Review any proposed package removals before
proceeding.

```sh
sudo apt install build-essential dpkg-dev ca-certificates curl rustup xz-utils
```

From the workspace root, verify the selected tools and build as your
regular user. The build host determines the minimum glibc version of the
binary.

```sh
rustc --version
cargo --version
./scripts/build-deb
```

The builder runs the Rust tests with `Cargo.lock`, verifies the pinned
TrustTunnel archive and runs the engine configuration test.
It packages the selected binaries, TrustTunnel, licenses, systemd units,
an example profile and installation instructions. `dpkg-shlibdeps` calculates shared
library dependencies. The build runs `tests/deb.sh` against the extracted
package before writing the `.deb` and its `.sha256` file to `target/dist/`.
No root access is needed for the build.

For a native offline build, run the version checks above while online
so rustup can install the toolchain. Cache dependencies with
`cargo fetch --locked` and the official engine with `./scripts/fetch-engine`.
Run `CARGO_NET_OFFLINE=true ./scripts/build-deb` to use those caches.
If the engine archive is unavailable, add `--external-engine` to either
command to produce a lower-versioned local test package. Follow the
[external engine instructions](debian.md#only-for-a-package-with-external-in-its-name)
before connecting. Both release packages always include the engine.

## Publish from a tag

The [native workflow](../.github/workflows/native-cli.yml)
runs Linux checks and builds Windows and macOS test bundles and installers when you push
a new version tag. The `v` prefix is optional. Moving or deleting a tag
skips the build jobs.

- **Stable** tags such as `1.0.5` or `v1.0.5` also start the
  [Release workflow](../.github/workflows/release.yml). Push only one
  stable tag per version.
- **Preview** tags append `--alpha` or `--beta` to the version, optionally
  followed by a number such as `.2`. For example, `1.0.5--alpha` and
  `v1.0.5--beta.2` produce test artifacts without publishing a release.

For the current workspace, `v0.1.5--alpha.1` selects the first numbered
alpha. The numeric component must match Cargo. Preview installers retain
the numeric product version. Identify the build by its workflow run, tag
and digest. Each successful native job uploads the CLI archive and an
installer artifact with its SHA-256 file for 14 days.

Once the native workflow is on the default branch, you can also
[run it manually](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow).

### Publish a stable release

1. Set the version once in `[workspace.package]` in the root `Cargo.toml`.
   Both `dexgram-cli` and `dexgram-core` inherit it. Run `cargo check --workspace`
   to refresh their entries in `Cargo.lock`. Match the upstream version in
   `packaging/debian/changelog`. For example, `0.1.4-1` packages version `0.1.4`.
2. To write custom release notes, commit `docs/releases/vX.Y.Z.md` for
   either tag format. When this file is missing or empty, GitHub
   [generates the notes](https://cli.github.com/manual/gh_release_create).
3. Review the commit, including the workflow, and complete any installation
   and [firewall tests](firewall.md#verify-the-target-host) on a disposable
   system. The tag selects the exact commit to publish, even on a release
   branch. Restrict permission to create release tags to trusted maintainers.
4. From the reviewed commit, create and push the tag. Replace `v0.1.4`
   with the version you are releasing.

```sh
git tag -a v0.1.4 -m "DexGram VPN 0.1.4"
git push origin refs/tags/v0.1.4
```

Follow **Actions → Release**. The build job runs on Debian 13 amd64.
It checks that the compiler selected by `rust-toolchain.toml` matches
the minimum Rust version of every workspace crate. It also checks the release
versions, formatting and Clippy before running
`./scripts/build-release`. This runs the Rust tests, checks the official
TrustTunnel engine, tests each Debian package and builds the NixOS source archive.
The workflow verifies all three SHA-256 files and checks that the archive
contains the Nix expressions, workspace manifest, lockfile, toolchain,
all workspace crates, the test fixture, GUI assets and desktop socket.

The stable workflow also calls the native workflow on the same revision.
Each matrix job builds the matching desktop and patched TrustTunnel
engine, exercises the portable CLI and checks installation, upgrade and
removal of the desktop on a hosted runner. A failed job blocks publication.
Review [signing and native validation](native-desktop.md#build-the-installers)
before selecting a stable tag. The current jobs do not provide publisher
signing or notarization.

Only the publish job has [`contents: write`](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions).
It downloads the Linux build and the three installer artifacts, checks
their digests and verifies that the tag still points to the tested commit.
It uses the built-in `GITHUB_TOKEN` to publish twelve files without a
manual approval step.

- `dexgram-vpn_X.Y.Z-REVISION_amd64.deb` (desktop and CLI) and its `.sha256` file
- `dexgram-vpn-cli_X.Y.Z-REVISION_amd64.deb` (CLI only) and its `.sha256` file
- `dexgram-vpn-nixos.tar.gz` and its `.sha256` file
- `dexgram-vpn-X.Y.Z-windows-x86_64-setup.exe` and its `.sha256` file
- `dexgram-vpn-X.Y.Z-macos-aarch64.pkg` and its `.sha256` file
- `dexgram-vpn-X.Y.Z-macos-x86_64.pkg` and its `.sha256` file

For a transient failure, inspect the run and any partial draft before
rerunning the failed job. The workflow never overwrites release assets.
If the code needs a fix, prepare a new version and tag.

## Build release files locally

1. Match the version in `Cargo.toml`, `Cargo.lock` and
   `packaging/debian/changelog`. The Debian revision follows a hyphen,
   for example `0.1.4-1`. The manual draft command also requires notes in
   `docs/releases/vX.Y.Z.md`.
2. Commit the changes. The release builder exports `HEAD`, so local
   edits and ignored files stay out of the release.
3. Run **one** of the commands below. Each one writes its assets to
   `target/dist/vX.Y.Z/`. Full builds produce both Debian packages and run
   the Rust tests and package checks. The NixOS-only build requires Git,
   Bash, tar and gzip.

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
container needs network access to Debian, static.rust-lang.org, crates.io
and GitHub for any missing TrustTunnel archive. All three builds
produce `dexgram-vpn-nixos.tar.gz` and a checksum. Keep this asset name
unchanged for [NixOS users tracking releases](../README.md#follow-stable-releases-on-nixos).
GitHub's automatic source archives have different names.

Before publishing, verify the checksums in the output directory and test
the [installation](debian.md) and [firewall behaviour](firewall.md)
on a disposable system. NixOS users can test the source archive with the
GUI included as shown below. Use `{}` for a CLI-only package. For system
installation, [list the authorized desktop users](../README.md#configure-the-service).

```sh
cd target/dist/v0.1.5
sha256sum -c ./*.sha256
nix-build --expr 'import (builtins.fetchTarball ("file://" + toString ./dexgram-vpn-nixos.tar.gz)) { withGui = true; }'
```

## Create a GitHub draft manually

Use this alternative only if you need to review a draft before publishing.
Do not also push a release tag for the same version.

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
from the same build. Run this from the repository root for `v0.1.4`.

```sh
curl -fsSL https://github.com/dexgram/vpn-linux-cli/releases/latest/download/dexgram-vpn-nixos.tar.gz |
  cmp - target/dist/v0.1.4/dexgram-vpn-nixos.tar.gz
```
