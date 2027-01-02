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
  # Iced loads these at runtime in both the development shell and the package.
  desktopLibraries = [
    pkgs.wayland
    pkgs.vulkan-loader
    pkgs.libglvnd
    pkgs.libxkbcommon
    (pkgs.libx11 or pkgs.xorg.libX11)
    (pkgs.libxcursor or pkgs.xorg.libXcursor)
    (pkgs.libxi or pkgs.xorg.libXi)
    (pkgs.libxrandr or pkgs.xorg.libXrandr)
    (pkgs.libxcb or pkgs.xorg.libxcb)
  ];
}
