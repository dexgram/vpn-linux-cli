{ pkgs ? import <nixpkgs> { }, withGui ? false, withKeyring ? withGui }:

let
  inherit (pkgs) lib;
  client = pkgs.callPackage ./trusttunnel.nix { };
  runtime = [ client pkgs.iproute2 pkgs.systemd ] ++ lib.optional withKeyring pkgs.libsecret;
  workspace = import ./rust-workspace.nix { inherit pkgs; };
  cli = (builtins.fromTOML (builtins.readFile ./crates/dexgram-cli/Cargo.toml)).package;
in
workspace.buildRustPackage {
  pname = "dexgram-vpn";
  inherit (workspace) version;
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      ./LICENSE
      ./README.md
      # Cargo tests live in the crates. The top-level tests run against built packages.
      ./crates
      ./examples/config.toml.example
      ./systemd
    ];
  };
  cargoLock.lockFile = ./Cargo.lock;
  cargoBuildFlags = [ "-p" "dexgram-cli" ] ++ lib.optionals withGui [ "-p" "dexgram-gui" ];
  cargoTestFlags = [ "--workspace" ] ++ lib.optionals (!withGui) [ "--exclude" "dexgram-gui" ];
  preCheck = ''
    echo "DexGram VPN — Running Linux CLI${lib.optionalString withGui " and GUI"} tests."
    echo "Compatibility tests also compile the Windows and macOS CLI crates for Linux."
    echo "Only Linux binaries will be installed."
  '';
  # Resolve privileged tools without consulting the calling user's PATH.
  DEXGRAM_TRUSTTUNNEL = "${client}/bin/trusttunnel_client";
  DEXGRAM_SECRET_TOOL = lib.optionalString withKeyring "${pkgs.libsecret}/bin/secret-tool";
  DEXGRAM_NFT = "${pkgs.nftables}/bin/nft";
  DEXGRAM_IP = "${pkgs.iproute2}/bin/ip";
  DEXGRAM_SYSTEMCTL = "${pkgs.systemd}/bin/systemctl";
  DEXGRAM_LOGINCTL = "${pkgs.systemd}/bin/loginctl";
  nativeBuildInputs = [ pkgs.makeWrapper ];
  postInstall = ''
    test -x "$out/bin/dexgram-vpn-exclude"
    install -Dm644 LICENSE "$out/share/licenses/dexgram-vpn/LICENSE"
    install -Dm644 examples/config.toml.example "$out/share/dexgram-vpn/config.toml.example"
    for unit in systemd/dexgram-vpn{,-early}.service ${lib.optionalString withGui "systemd/dexgram-vpn-desktop@.service"}; do
      dest="$out/lib/systemd/system/$(basename "$unit")"
      install -Dm644 "$unit" "$dest"
      substituteInPlace "$dest" \
        --replace-fail /usr/local/bin/dexgram-vpn "$out/bin/dexgram-vpn"
    done
    wrapProgram "$out/bin/dexgram-vpn" \
      --prefix PATH : ${lib.makeBinPath runtime}
  '' + lib.optionalString withGui ''
    install -Dm644 systemd/dexgram-vpn-desktop.socket "$out/lib/systemd/system/dexgram-vpn-desktop.socket"
    install -Dm644 crates/dexgram-gui/assets/com.dexgram.VPN.desktop "$out/share/applications/com.dexgram.VPN.desktop"
    install -Dm644 crates/dexgram-gui/assets/logo.svg "$out/share/icons/hicolor/scalable/apps/com.dexgram.VPN.svg"
    install -m644 crates/dexgram-gui/assets/{Unicode,flag-icons}-LICENSE "$out/share/licenses/dexgram-vpn/"
    wrapProgram "$out/bin/dexgram-vpn-gui" \
      --prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath workspace.desktopLibraries}
  '';
  meta = {
    inherit (cli) description;
    license = lib.licenses.asl20;
    mainProgram = "dexgram-vpn";
    platforms = client.meta.platforms;
  };
}
