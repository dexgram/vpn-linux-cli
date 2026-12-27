{ pkgs ? import <nixpkgs> { }, withKeyring ? false }:

let
  inherit (pkgs) lib;
  client = pkgs.callPackage ./trusttunnel.nix { };
  runtime = [ client pkgs.iproute2 ] ++ lib.optional withKeyring pkgs.libsecret;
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
      ./systemd/dexgram-vpn.service
    ];
  };
  cargoLock.lockFile = ./Cargo.lock;
  nativeBuildInputs = [ pkgs.makeWrapper ];
  postInstall = ''
    install -Dm644 LICENSE "$out/share/licenses/dexgram-vpn/LICENSE"
    install -Dm644 examples/config.toml.example "$out/share/dexgram-vpn/config.toml.example"
    install -Dm644 systemd/dexgram-vpn.service "$out/lib/systemd/system/dexgram-vpn.service"
    substituteInPlace "$out/lib/systemd/system/dexgram-vpn.service" \
      --replace-fail /usr/local/bin/dexgram-vpn "$out/bin/dexgram-vpn"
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
