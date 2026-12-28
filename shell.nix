{ pkgs ? import <nixpkgs> { }, withKeyring ? false }:

let
  workspace = import ./rust-workspace.nix { inherit pkgs; };
in
pkgs.mkShell {
  DEXGRAM_NFT = "${pkgs.nftables}/bin/nft";
  DEXGRAM_IP = "${pkgs.iproute2}/bin/ip";
  DEXGRAM_LOGINCTL = "${pkgs.systemd}/bin/loginctl";
  packages = with pkgs; workspace.tools ++ [
    iproute2
    nftables
    util-linux
    systemd
    (callPackage ./trusttunnel.nix { })
  ] ++ lib.optional withKeyring libsecret;
}
