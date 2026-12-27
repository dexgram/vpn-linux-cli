{ pkgs ? import <nixpkgs> { }, withKeyring ? false }:

pkgs.mkShell {
  DEXGRAM_NFT = "${pkgs.nftables}/bin/nft";
  DEXGRAM_IP = "${pkgs.iproute2}/bin/ip";
  DEXGRAM_SYSTEMD_RUN = "${pkgs.systemd}/bin/systemd-run";
  DEXGRAM_LOGINCTL = "${pkgs.systemd}/bin/loginctl";
  packages = with pkgs; [
    cargo
    rustc
    rustfmt
    clippy
    iproute2
    nftables
    util-linux
    systemd
    (callPackage ./trusttunnel.nix { })
  ] ++ lib.optional withKeyring libsecret;
}
