{ config, lib, pkgs, ... }:

let
  cfg = config.services.dexgram-vpn;
  resolver = lib.optional config.services.resolved.enable "systemd-resolved.service";
in
{
  options.services.dexgram-vpn = {
    enable = lib.mkEnableOption "the DexGram VPN system service";

    package = lib.mkOption {
      type = lib.types.package;
      default = import ./default.nix { inherit pkgs; };
      defaultText = lib.literalExpression "import ./default.nix { inherit pkgs; }";
      description = "DexGram VPN package including the connection and early firewall units.";
    };

    autoStart = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Start DexGram VPN at boot. Disable for a manual first connection.";
    };
  };

  config = lib.mkIf cfg.enable {
    warnings =
      lib.optional
        (config.networking.nftables.enable && (config.networking.nftables.flushRuleset or false))
        "A full nftables ruleset flush removes the DexGram kill switch. Use table-scoped updates and verify firewall reloads."
      ++ lib.optional (!config.services.resolved.enable)
        "For automatic TUN DNS with DexGram VPN, set services.resolved.enable to true. The kill switch blocks direct DNS to LAN routers. You can ignore this warning if you already manage tunnel DNS or only use SOCKS.";

    # Never evaluate account credentials through Nix. The service reads the
    # private /etc/dexgram-vpn/config.toml file at runtime.
    environment.systemPackages = [ cfg.package ];
    systemd.packages = [ cfg.package ];
    systemd.services.dexgram-vpn = {
      overrideStrategy = "asDropin";
      wantedBy = lib.optional cfg.autoStart "multi-user.target";
      # TrustTunnel configures per-link DNS with resolvectl during TUN setup.
      wants = resolver;
      after = resolver;
      path = [ pkgs.systemd ];
    };
  };
}
