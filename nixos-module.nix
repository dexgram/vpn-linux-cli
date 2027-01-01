{ config, lib, pkgs, ... }:

let
  cfg = config.services.dexgram-vpn;
  withGui = cfg.desktopUsers != [ ];
  resolver = lib.optional config.services.resolved.enable "systemd-resolved.service";
in
{
  options.services.dexgram-vpn = {
    enable = lib.mkEnableOption "the DexGram VPN system service";

    package = lib.mkOption {
      type = lib.types.package;
      default = import ./default.nix { inherit pkgs withGui; };
      defaultText = lib.literalExpression "import ./default.nix { inherit pkgs withGui; }";
      description = "DexGram VPN package. Include the desktop units when desktopUsers is set.";
    };

    desktopUsers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = ''
        Install the optional GUI and grant these users access to system VPN
        metadata and server lists. An active local login also permits starting,
        switching and stopping the VPN for the whole machine.
      '';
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
    users.groups.dexgram-vpn = lib.mkIf withGui { members = cfg.desktopUsers; };
    systemd.sockets.dexgram-vpn-desktop = lib.mkIf withGui {
      overrideStrategy = "asDropin";
      wantedBy = [ "sockets.target" ];
    };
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
