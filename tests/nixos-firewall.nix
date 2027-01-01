# Run with nix-build tests/nixos-firewall.nix --no-out-link on a KVM host.
# The VM uses local test doubles for both services and no live account.
{ pkgs ? import <nixpkgs> { }, disableNetCls ? false }:

let
  client = (import ../default.nix { inherit pkgs; }).overrideAttrs (old: {
    postInstall = old.postInstall + ''
      cargo test --locked --offline --release -p dexgram-cli --lib --bin dexgram-vpn --features netns-test \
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

  # A separate network namespace answers on a simulated public uplink.
  # The TUN table captures the same addresses, so a reply proves bypass,
  # correct address translation and return routing, without Internet access.
  peer = pkgs.writeText "dexgram-test-peer.py" ''
    from pathlib import Path
    import os
    import selectors
    import socket
    import subprocess
    import sys

    links = [(socket.AF_INET, "198.51.100.1", "198.51.100.2"),
             (socket.AF_INET6, "2001:db8::1", "2001:db8::2")]
    kinds = (socket.SOCK_STREAM, socket.SOCK_DGRAM)
    if sys.argv[1] == "untrusted":
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(4)
            sock.connect("\x00dexgram-vpn.exclude.v3")
            assert sock.recv(1024) != b"ready"
        assert "dexgram-vpn-exclude-" not in Path("/proc/self/cgroup").read_text()
        sys.exit(0)
    if sys.argv[1] == "moved":
        groups = Path("/proc/self/cgroup").read_text().splitlines()
        assert os.getuid() == 1000
        assert any(line.startswith("0::") and "/app.slice/app-test-moved.scope" in line for line in groups), groups
        assert any("net_cls" in line and line.endswith(":/dexgram-vpn-exclude-1000") for line in groups), groups
        sys.argv[1] = "excluded"
    if sys.argv[1] == "fallback":
        # Keep the same socket and conntrack entry throughout. Once the
        # first reply arrives, the NAT chain will no longer see this flow.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.connect(("198.51.100.1", 17894))
            sock.send(b"before")
            assert sock.recv(128) == b"198.51.100.2"
            rule = ["pref", "30798", "to", "198.51.100.1/32", "fwmark", "0x44475801", "lookup", "880"]
            subprocess.run(["ip", "-4", "rule", "add", *rule], check=True)
            try:
                # The guest's observer chains verify where this packet stops.
                try:
                    sock.send(b"during")
                except PermissionError:
                    pass
            finally:
                subprocess.run(["ip", "-4", "rule", "del", *rule], check=True)
            sock.send(b"after")
            assert sock.recv(128) == b"198.51.100.2"
        sys.exit(0)
    if sys.argv[1] == "serve":
        selector = selectors.DefaultSelector()
        for family, address, _ in links:
            for kind in kinds:
                for port in (17894, 53, 853):
                    sock = socket.socket(family, kind)
                    sock.bind((address, port))
                    if kind == socket.SOCK_STREAM:
                        sock.listen()
                    selector.register(sock, selectors.EVENT_READ)
        while True:
            for event, _ in selector.select():
                sock = event.fileobj
                if sock.type == socket.SOCK_STREAM:
                    conn, addr = sock.accept()
                    with conn:
                        conn.sendall(addr[0].encode())
                else:
                    _, addr = sock.recvfrom(1024)
                    sock.sendto(addr[0].encode(), addr)

    def probe(family, address, kind, port):
        with socket.socket(family, kind) as sock:
            sock.settimeout(0.5)
            if sys.argv[1] == "marked":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x44475801)
            sock.connect((address, port))
            if kind == socket.SOCK_DGRAM:
                sock.send(b"test")
            return sock.recv(128).decode()

    for family, address, expected in links:
        for kind in kinds:
            for port in (17894, 53, 853):
                allowed = sys.argv[1] == "baseline" or (sys.argv[1] == "excluded" and port == 17894)
                try:
                    result = probe(family, address, kind, port)
                except OSError:
                    if allowed:
                        raise
                else:
                    assert allowed and result == expected, (address, kind, port, result)
  '';

  engine = pkgs.writeShellScript "dexgram-test-engine" ''
    set -eu
    test "$1" = "--config"
    grep -q 'device_name = "dexgram0"' "$2"
    # Paris supports QUIC. Vienna requires an HTTP/2 retry on the same gateway.
    if grep -q 'hostname = "vienna.test"' "$2"; then
      if grep -q 'upstream_protocol = "http3"' "$2"; then
        echo "Failed to ping location" >&2
        exit 1
      fi
      grep -q 'upstream_protocol = "http2"' "$2"
      echo "Selected endpoint: tcp://vienna.test" >&2
    else
      grep -q 'upstream_protocol = "http3"' "$2"
      echo "Selected endpoint: udp://paris.test" >&2
    fi
    ip tuntap add dev dexgram0 mode tun
    cleanup() {
      ip -4 rule del pref 30801 table 880 || true
      ip -6 rule del pref 30801 table 880 || true
      ip tuntap del dev dexgram0 mode tun
    }
    trap cleanup EXIT
    trap 'exit 0' TERM
    ip address add 172.16.0.2/32 dev dexgram0
    ip -6 address add fd00:dead::2/128 dev dexgram0 nodad
    ip link set dexgram0 up
    # Mirror TrustTunnel's priority and routing table for the simulated WAN.
    ip -4 route add 198.51.100.1/32 dev dexgram0 table 880
    ip -6 route add 2001:db8::1/128 dev dexgram0 table 880
    ip -4 rule add pref 30801 table 880
    ip -6 rule add pref 30801 table 880
    # Mirror TrustTunnel's per-link DNS setup using a test-only resolver.
    ip route add 192.0.2.53/32 dev dexgram0
    resolvectl dns dexgram0 192.0.2.53
    resolvectl domain dexgram0 '~.'
    echo "Successfully connected to endpoint" >&2
    while true; do sleep 0.1; done
  '';
in
pkgs.testers.runNixOSTest {
  name = "dexgram-vpn-firewall" + pkgs.lib.optionalString disableNetCls "-without-net-cls";

  nodes.machine = {
    imports = [ ../nixos-module.nix ];
    # A real local logind session with its own user manager, no admin group
    # and no authorization agent. Keep it alive across the server switch.
    users.users.alice = {
      isNormalUser = true;
      uid = 1000;
    };
    security.pam.services.dexgram-test-login.startSession = true;
    systemd.services.dexgram-test-login = {
      environment.XDG_SESSION_CLASS = "user";
      environment.XDG_SESSION_TYPE = "tty";
      serviceConfig = {
        User = "alice";
        PAMName = "dexgram-test-login";
        ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
      };
    };
    services.resolved.enable = true;
    services.dexgram-vpn = {
      enable = true;
      autoStart = false;
      package = client;
    };
    boot.kernelModules = [ "dummy" "tun" "nf_tables" "veth" ];
    boot.kernelParams = pkgs.lib.optional disableNetCls "cgroup_no_v1=net_cls";
    boot.kernel.sysctl."net.ipv4.conf.all.src_valid_mark" = 1;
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
    systemd.services.dexgram-test-peer = {
      path = [ pkgs.iproute2 ];
      script = ''
        set -eu
        ip netns add test-peer
        ip link add testwan type veth peer name testpeer netns test-peer
        ip link set testwan up
        ip addr add 198.51.100.2/24 dev testwan
        ip -6 addr add 2001:db8::2/64 dev testwan nodad
        ip -n test-peer link set testpeer up
        ip -n test-peer addr add 198.51.100.1/24 dev testpeer
        ip -n test-peer -6 addr add 2001:db8::1/64 dev testpeer nodad
        exec ip netns exec test-peer ${pkgs.python3}/bin/python ${peer} serve
      '';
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
    probe = "${pkgs.python3}/bin/python ${peer} "
    machine.fail("dexgram-vpn-exclude touch /tmp/unexpected-execution")
    machine.succeed("test ! -e /tmp/unexpected-execution")
    machine.succeed("systemctl start dexgram-test-peer")
    machine.wait_until_succeeds(probe + "baseline")
    machine.succeed("systemctl start dexgram-test-api")
    machine.wait_for_open_port(18895)
    machine.succeed("systemctl start dexgram-test-tun")
    machine.wait_until_succeeds("dexgram-vpn status | grep 'Connected to Paris.*http3'")
    machine.succeed("nft -n list table inet dexgram_vpn | grep '192.0.2.1 udp dport 443'")
    machine.fail("nft -n list table inet dexgram_vpn | grep '192.0.2.1 tcp dport 443'")
    machine.succeed("resolvectl dns dexgram0 | grep -F 192.0.2.53")
    machine.succeed("resolvectl domain dexgram0 | grep -F '~.'")
    machine.fail("dexgram-vpn status | grep 'only LAN DNS'")
    machine.succeed(probe + "blocked")
    device = "/var/lib/dexgram-test/dexgram-vpn/device-id"
    original_id = machine.succeed(f"cat {device}")
    if machine.execute("grep -qw cgroup_no_v1=net_cls /proc/cmdline")[0] == 0:
        # A kernel without net_cls must still support the regular protected TUN.
        machine.fail("dexgram-vpn-exclude --check >/tmp/exclude.log 2>&1")
        machine.succeed("grep -F net_cls /tmp/exclude.log")
        machine.fail("dexgram-vpn-exclude touch /tmp/unexpected-execution")
        machine.succeed("test ! -e /tmp/unexpected-execution")
        machine.succeed("test -z \"$(ip -4 rule show pref 30799)$(ip -6 rule show pref 30799)\"")
        machine.succeed("! nft list table inet dexgram_vpn | grep -q split_")
        machine.succeed("dexgram-vpn status | grep 'Connected to Paris'")
        machine.succeed(probe + "blocked")
    else:
        # A priority collision must not launch the command or disable the VPN.
        # Fail on the second family to exercise rollback of the first.
        machine.succeed("ip -6 rule add pref 30799 fwmark 123 table main")
        machine.fail("dexgram-vpn-exclude touch /tmp/unexpected-execution")
        machine.succeed("test ! -e /tmp/unexpected-execution")
        machine.succeed("test -z \"$(ip -4 rule show pref 30799)\"")
        machine.succeed("ip -6 rule del pref 30799 fwmark 123 table main")
        machine.succeed("dexgram-vpn-exclude --check")
        # An unmarked connection initially selects the TUN. Check the actual
        # egress on both sides of the postrouting guard, outside DexGram's table.
        machine.succeed("ip -4 route get 198.51.100.1 | grep -w dexgram0")
        for chain, priority in [("before_guard", -1), ("after_guard", 1)]:
            machine.succeed(f"nft 'add chain inet unrelated {chain} {{ type filter hook postrouting priority {priority}; policy accept; }}'")
            machine.succeed(f"nft 'add rule inet unrelated {chain} oifname \"dexgram0\" ip daddr 198.51.100.1 udp dport 17894 ct state established ct mark 0x44475801 counter'")
        machine.succeed("dexgram-vpn-exclude " + probe + "fallback")
        machine.succeed("nft list chain inet unrelated before_guard | grep -E 'counter packets [1-9]'")
        machine.succeed("nft list chain inet unrelated after_guard | grep -F 'counter packets 0 '")
        # A socket with a different owner in the root network class stays protected.
        machine.succeed("dexgram-vpn-exclude setpriv --reuid=65534 --regid=65534 --clear-groups " + probe + "blocked")
        machine.succeed("status=0; dexgram-vpn-exclude sh -c 'exit 47' || status=$?; test $status = 47")
        machine.succeed("systemctl start dexgram-test-login")
        machine.wait_for_unit("user@1000.service")
        machine.wait_until_succeeds("loginctl show-user 1000 -p State --value | grep -Fx active")
        alice = (
            "setpriv --reuid=1000 --regid=users --clear-groups --no-new-privs "
            "env HOME=/home/alice XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "
            "systemd-run --user --no-ask-password --quiet --pipe --wait --collect --expand-environment=no -- "
        )
        exclude = alice + "${client}/bin/dexgram-vpn-exclude "
        machine.succeed(alice + probe + "untrusted")
        machine.succeed(exclude + "--check </dev/null | grep -F net_cls")
        machine.succeed(exclude + "sh -c 'test $(id -u) = 1000 && exec " + probe + "excluded'")
        # Simulate a desktop application creating a new systemd scope after exec.
        # The unexcluded instance below runs the very same probe under the same UID.
        moved = (
            exclude + "${pkgs.systemd}/bin/systemd-run --user --scope --quiet --collect "
            "--no-ask-password --expand-environment=no --slice=app.slice --unit=app-test-moved.scope -- "
        )
        machine.succeed(moved + probe + "moved")
        # Keep one excluded process alive during concurrent traffic and switches.
        pid = "/run/user/1000/excluded.pid"
        machine.succeed(moved.replace("app-test-moved.scope", "app-test-survivor.scope") + "sh -c 'echo $$ >" + pid + "; exec sleep 120' </dev/null >/tmp/exclude.log 2>&1 &")
        machine.wait_until_succeeds("test -s " + pid)
        machine.succeed("dexgram-vpn firewall status | grep 'application exclusions active'")
        machine.succeed(alice + probe + "blocked")
        machine.succeed(probe + "blocked")
        machine.succeed(probe + "marked")
        # A second terminal controls the existing session without its custom API
        # or profile path. Only the original process reads the saved account.
        machine.fail("dexgram-vpn connect --server missing.test")
        machine.succeed("dexgram-vpn status | grep 'Connected to Paris'")
        machine.succeed("dexgram-vpn connect AT")
        machine.wait_until_succeeds("dexgram-vpn status | grep 'Connected to Vienna.*TUN.*kill switch on.*http2'")
        machine.succeed("nft -n list table inet dexgram_vpn | grep '192.0.2.2 tcp dport 443'")
        machine.fail("nft -n list table inet dexgram_vpn | grep '192.0.2.2 udp dport 443'")
        machine.succeed("dexgram-vpn firewall status | grep 'application exclusions active'")
        machine.succeed(exclude + probe + "excluded")
        machine.succeed("kill $(cat " + pid + ")")
        machine.wait_until_succeeds("test -z \"$(ip -4 rule show pref 30799)$(ip -6 rule show pref 30799)\"")
        machine.succeed("! nft list table inet dexgram_vpn | grep -q split_")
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
