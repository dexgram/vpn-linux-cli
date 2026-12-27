# Run with nix-build tests/nixos-firewall.nix --no-out-link on a KVM host.
# The VM uses local test doubles for both services and no live account.
{ pkgs ? import <nixpkgs> { } }:

let
  client = (import ../default.nix { inherit pkgs; }).overrideAttrs (old: {
    postInstall = old.postInstall + ''
      cargo test --locked --offline --release --lib --bin dexgram-vpn --features netns-test \
        --no-run --message-format json | ${pkgs.jq}/bin/jq -r \
        'select(.reason == "compiler-artifact" and .profile.test and .executable != null)
         | [.target.kind[0], .executable] | @tsv' |
        while read -r kind binary; do
          install -Dm755 "$binary" "$out/libexec/dexgram-vpn/$kind-test"
        done
      test -x "$out/libexec/dexgram-vpn/lib-test"
      test -x "$out/libexec/dexgram-vpn/bin-test"
    '';
  });

  api = pkgs.writeText "dexgram-test-api.py" ''
    import json
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from pathlib import Path

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            # The old tunnel cannot reach the API. Only login during a
            # fresh connection (after the previous engine stops) can work.
            if Path("/sys/class/net/dexgram0").exists():
                self.send_error(503)
                return
            replies = {
                "/v1/auth/account-id": {"token": "test-token"},
                "/v1/vpn/servers": {"servers": [
                    {"country": "FR", "city": "Paris", "domain": "paris.test", "ipv4": "192.0.2.1"},
                    {"country": "AT", "city": "Vienna", "domain": "vienna.test", "ipv4": "192.0.2.2"}
                ]},
                "/v1/vpn/token": {
                    "status": "active",
                    "credentials": {"username": "fake", "password": "fake"}
                },
                "/v1/auth/logout": {"success": True},
            }
            data = json.dumps(replies[self.path]).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_POST = do_GET

    HTTPServer(("127.0.0.1", 18895), Handler).serve_forever()
  '';

  engine = pkgs.writeShellScript "dexgram-test-engine" ''
    set -eu
    test "$1" = "--config"
    grep -q 'device_name = "dexgram0"' "$2"
    ip tuntap add dev dexgram0 mode tun
    trap 'ip tuntap del dev dexgram0 mode tun' EXIT
    trap 'exit 0' TERM
    ip address add 172.16.0.2/32 dev dexgram0
    ip link set dexgram0 up
    # Mirror TrustTunnel's per-link DNS setup using a test-only resolver.
    ip route add 192.0.2.53/32 dev dexgram0
    resolvectl dns dexgram0 192.0.2.53
    resolvectl domain dexgram0 '~.'
    echo "Successfully connected to endpoint" >&2
    while true; do sleep 0.1; done
  '';
in
pkgs.testers.runNixOSTest {
  name = "dexgram-vpn-firewall";

  nodes.machine = {
    imports = [ ../nixos-module.nix ];
    services.resolved.enable = true;
    services.dexgram-vpn = {
      enable = true;
      autoStart = false;
      package = client;
    };
    boot.kernelModules = [ "dummy" "tun" "nf_tables" ];
    environment.systemPackages = [
      pkgs.iproute2 pkgs.nftables pkgs.util-linux
      (pkgs.callPackage ../trusttunnel.nix { })
    ];
    systemd.services.dexgram-vpn-early = {
      overrideStrategy = "asDropin";
      wantedBy = [ "multi-user.target" ];
    };
    systemd.services.dexgram-test-api = {
      serviceConfig.ExecStart = "${pkgs.python3}/bin/python ${api}";
    };
    systemd.services.dexgram-test-tun = {
      environment.DEXGRAM_BACKEND_URL = "http://127.0.0.1:18895";
      environment.XDG_CONFIG_HOME = "/var/lib/dexgram-test/config";
      environment.XDG_STATE_HOME = "/var/lib/dexgram-test";
      serviceConfig.KillMode = "mixed";
      path = [ pkgs.iproute2 pkgs.gnugrep pkgs.systemd ];
      script = ''
        if ! test -e "$XDG_CONFIG_HOME/dexgram-vpn/config.toml"; then
          ${client}/bin/dexgram-vpn login --file --account-stdin <<< '0123456789012345'
        fi
        exec ${client}/bin/dexgram-vpn connect --personal FR --tun --block-lan --client ${engine}
      '';
    };
  };

  testScript = ''
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("systemd-resolved.service")
    machine.succeed("systemctl show -p After --value dexgram-vpn.service | grep -F systemd-resolved.service")
    machine.succeed("grep -F 'nameserver 127.0.0.53' /etc/resolv.conf")
    machine.wait_for_unit("dexgram-vpn-early.service")
    machine.succeed("dexgram-vpn firewall status | grep absent")
    machine.succeed("dexgram-vpn firewall check")
    machine.succeed("${client}/libexec/dexgram-vpn/lib-test --ignored --test-threads=1")
    machine.succeed("${client}/libexec/dexgram-vpn/bin-test --ignored --test-threads=1")
    machine.fail("systemctl start dexgram-vpn")
    machine.succeed("systemctl show -p ExecMainStatus --value dexgram-vpn | grep -x 78")
    machine.succeed("nft add table inet unrelated")
    machine.succeed("systemctl start dexgram-test-api")
    machine.wait_for_open_port(18895)
    machine.succeed("systemctl start dexgram-test-tun")
    machine.wait_until_succeeds("dexgram-vpn status | grep 'Connected to Paris'")
    machine.succeed("resolvectl dns dexgram0 | grep -F 192.0.2.53")
    machine.succeed("resolvectl domain dexgram0 | grep -F '~.'")
    machine.fail("dexgram-vpn status | grep 'only LAN DNS'")
    # A second terminal controls the existing session without its custom API
    # or profile path. Only the original process reads the saved account.
    device = "/var/lib/dexgram-test/dexgram-vpn/device-id"
    original_id = machine.succeed(f"cat {device}")
    machine.fail("dexgram-vpn connect --server missing.test")
    machine.succeed("dexgram-vpn status | grep 'Connected to Paris'")
    machine.succeed("dexgram-vpn connect AT")
    machine.wait_until_succeeds("dexgram-vpn status | grep 'Connected to Vienna.*TUN.*kill switch on'")
    machine.succeed("resolvectl domain dexgram0 | grep -F '~.'")
    machine.succeed("dexgram-vpn firewall status | grep connected")
    machine.succeed("dexgram-vpn connect --server paris.test")
    machine.wait_until_succeeds("dexgram-vpn status | grep 'Connected to Paris'")
    assert machine.succeed(f"cat {device}") == original_id
    machine.succeed("dexgram-vpn firewall status | grep connected")
    machine.fail("dexgram-vpn firewall release")
    machine.succeed("dexgram-vpn lockdown-mode set on")
    machine.succeed("dexgram-vpn disconnect")
    machine.wait_until_succeeds("dexgram-vpn firewall status | grep blocked")
    machine.wait_until_succeeds("systemctl show -p ActiveState --value dexgram-test-tun | grep -x inactive")
    machine.fail("resolvectl dns dexgram0")
    machine.fail("dexgram-vpn firewall release")
    machine.succeed("dexgram-vpn lockdown-mode set off")
    machine.succeed("dexgram-vpn firewall status | grep absent")

    machine.succeed("systemctl start dexgram-test-tun")
    machine.wait_until_succeeds("dexgram-vpn status | grep 'Connected to Paris'")
    machine.succeed("nft add rule inet dexgram_vpn output ip daddr 192.0.2.24 drop")
    machine.wait_until_succeeds("systemctl is-failed dexgram-test-tun")
    machine.succeed("dexgram-vpn firewall status | grep blocked")
    machine.succeed("dexgram-vpn firewall release")
    machine.succeed("nft list table inet unrelated")

    machine.succeed("dexgram-vpn lockdown-mode set on")
    machine.shutdown()
    machine.start()
    machine.wait_for_unit("dexgram-vpn-early.service")
    machine.succeed("dexgram-vpn firewall status | grep blocked")
    machine.succeed("dexgram-vpn lockdown-mode reset")
    machine.succeed("dexgram-vpn firewall status | grep absent")
  '';
}
