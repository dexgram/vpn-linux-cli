{ pkgs ? import <nixpkgs> { }, withKeyring ? false }:

let
  inherit (pkgs) lib;
  client = pkgs.callPackage ./trusttunnel.nix { };
  runtime = [ client pkgs.iproute2 pkgs.systemd ] ++ lib.optional withKeyring pkgs.libsecret;
  manifest = builtins.fromTOML (builtins.readFile ./Cargo.toml);
in
pkgs.rustPlatform.buildRustPackage {
  pname = manifest.package.name;
  inherit (manifest.package) version;
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      ./LICENSE
      ./README.md
      ./src
      ./tests
      ./examples/config.toml.example
      ./systemd
    ];
  };
  cargoLock.lockFile = ./Cargo.lock;
  # Resolve privileged tools without consulting the calling user's PATH.
  DEXGRAM_NFT = "${pkgs.nftables}/bin/nft";
  DEXGRAM_IP = "${pkgs.iproute2}/bin/ip";
  DEXGRAM_SYSTEMCTL = "${pkgs.systemd}/bin/systemctl";
  DEXGRAM_SYSTEMD_RUN = "${pkgs.systemd}/bin/systemd-run";
  DEXGRAM_LOGINCTL = "${pkgs.systemd}/bin/loginctl";
  nativeBuildInputs = [ pkgs.makeWrapper ];
  postInstall = ''
    test -x "$out/bin/dexgram-vpn-exclude"
    install -Dm644 LICENSE "$out/share/licenses/dexgram-vpn/LICENSE"
    install -Dm644 examples/config.toml.example "$out/share/dexgram-vpn/config.toml.example"
    for unit in systemd/dexgram-vpn*.service; do
      dest="$out/lib/systemd/system/$(basename "$unit")"
      install -Dm644 "$unit" "$dest"
      substituteInPlace "$dest" \
        --replace-fail /usr/local/bin/dexgram-vpn "$out/bin/dexgram-vpn"
    done
    wrapProgram "$out/bin/dexgram-vpn" \
      --prefix PATH : ${lib.makeBinPath runtime}
  '';
  meta = {
    inherit (manifest.package) description;
    license = lib.licenses.asl20;
    mainProgram = "dexgram-vpn";
    platforms = client.meta.platforms;
  };
}
