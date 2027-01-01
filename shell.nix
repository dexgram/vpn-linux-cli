{ pkgs ? import <nixpkgs> { }, withGui ? false, withKeyring ? withGui }:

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
  shellHook = pkgs.lib.optionalString withGui ''
    export LD_LIBRARY_PATH="${pkgs.lib.makeLibraryPath workspace.desktopLibraries}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  '';
  packages = with pkgs; workspace.tools ++ [
    iproute2
    nftables
    util-linux
    systemd
    client
  ] ++ lib.optional withKeyring libsecret;
}
