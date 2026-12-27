{ lib, stdenvNoCC, fetchurl }:

# Official archives and checksums from TrustTunnel/TrustTunnelNix
# 3a2c2fe9d276cf008793972c555cc36a456ff496, pkgs/trusttunnel-client.nix.
let
  version = "1.3.0";
  sources = {
    x86_64-linux = {
      suffix = "linux-x86_64";
      hash = "sha256-medkuywID3pgxEG1Gtdfp+wA5sioCv42AwrzcgG6Mvc=";
    };
    aarch64-linux = {
      suffix = "linux-aarch64";
      hash = "sha256-g37GRSDVRs3456MnYUWJ9k3GxPMOQI43iN57+u8FtSs=";
    };
  };
  archive = sources.${stdenvNoCC.hostPlatform.system}
    or (throw "TrustTunnel requires x86_64 or aarch64 Linux.");
  name = "trusttunnel_client-v${version}-${archive.suffix}";
in
stdenvNoCC.mkDerivation {
  pname = "trusttunnel-client";
  inherit version;
  src = fetchurl {
    url = "https://github.com/TrustTunnel/TrustTunnelClient/releases/download/v${version}/${name}.tar.gz";
    inherit (archive) hash;
  };
  sourceRoot = name;
  dontStrip = true;
  installPhase = ''
    runHook preInstall
    install -Dm755 trusttunnel_client "$out/bin/trusttunnel_client"
    install -Dm644 LICENSE "$out/share/doc/trusttunnel-client/LICENSE"
    runHook postInstall
  '';
  meta = {
    mainProgram = "trusttunnel_client";
    platforms = builtins.attrNames sources;
    license = lib.licenses.asl20;
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
  };
}
