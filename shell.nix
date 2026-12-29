{ pkgs ? import <nixpkgs> { }, withKeyring ? false }:

let
  workspace = import ./rust-workspace.nix { inherit pkgs; };
  client = pkgs.callPackage ./trusttunnel.nix { };
in
pkgs.mkShell {
  DEXGRAM_TRUSTTUNNEL = "${client}/bin/trusttunnel_client";
  DEXGRAM_SECRET_TOOL = pkgs.lib.optionalString withKeyring "${pkgs.libsecret}/bin/secret-tool";
  DEXGRAM_NFT = "${pkgs.nftables}/bin/nft";
  DEXGRAM_IP = "${pkgs.iproute2}/bin/ip";
  DEXGRAM_LOGINCTL = "${pkgs.systemd}/bin/loginctl";
  packages = with pkgs; workspace.tools ++ [
    iproute2
    nftables
    util-linux
    systemd
    client
  ] ++ lib.optional withKeyring libsecret;
}
