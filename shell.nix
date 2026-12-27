{ pkgs ? import <nixpkgs> { }, withKeyring ? false }:

pkgs.mkShell {
  packages = with pkgs; [
    cargo
    rustc
    rustfmt
    clippy
    iproute2
    (callPackage ./trusttunnel.nix { })
  ] ++ lib.optional withKeyring libsecret;
}
