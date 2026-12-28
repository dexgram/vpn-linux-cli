{ pkgs }:

let
  inherit (pkgs) lib rustc cargo;
  package = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package;
  minimum = package.rust-version;
in
# Use the same nixpkgs toolchain for the package and the development shell.
assert lib.assertMsg
  (lib.versionAtLeast rustc.version minimum && lib.versionAtLeast cargo.version minimum)
  "DexGram VPN requires Rust and Cargo ${minimum} or newer. This nixpkgs provides rustc ${rustc.version} and Cargo ${cargo.version}. Use a newer nixpkgs.";
{
  inherit (package) version;
  inherit (pkgs.rustPlatform) buildRustPackage;
  tools = [ cargo rustc pkgs.rustfmt pkgs.clippy ];
}
