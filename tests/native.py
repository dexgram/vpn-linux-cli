#!/usr/bin/env python3
"""Exercise the native CLIs and engine without changing host routes or DNS."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ACCOUNT = b"0123456789012345\n"
REJECTED = b"1111222233334444\n"
TOKEN = "fixture.session"
PASSWORD = 'fixture-"password\\é'
PRIVATE = (ACCOUNT.strip(), REJECTED.strip(), TOKEN.encode(), b"fixture-private", b"fixture-user", b"password", b"192.0.2.")
DISCONNECTED = {"version": 1, "state": "disconnected"}


def server(domain, index=1):
    return dict(country="CA", city="Québec", domain=domain, ipv4=f"192.0.2.{index}",
                ipv6="2001:db8::1", loadRate=index, premiumOnly=False)


class Api(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.handle_api()

    def do_POST(self):
        self.handle_api()

    def handle_api(self):
        body = self.rfile.read(int(self.headers.get("content-length", "0")))
        data = json.loads(body) if body else None
        bearer = self.headers.get("Authorization")
        self.server.calls.append(self.path)
        if self.path == "/v1/auth/account-id":
            assert self.command == "POST" and not bearer
            if data == {"accountId": REJECTED.decode().strip()}:
                self.send_error(401, "fixture-private")
                return
            assert data == {"accountId": ACCOUNT.decode().strip()}
            reply = {"token": TOKEN}
        else:
            assert bearer == f"Bearer {TOKEN}"
            if self.path == "/v1/vpn/servers":
                assert self.command == "GET" and data is None
                if pause := getattr(self.server, "pause_catalog", None):
                    received, resume = pause
                    received.set()
                    assert resume.wait(15), "Catalog response never released"
                reply = {"servers": self.server.catalog}
            elif self.path == "/v1/vpn/token":
                fingerprint = uuid.UUID(data["deviceFingerprint"])
                assert fingerprint.version == 4
                self.server.devices.add(fingerprint)
                reply = dict(status="active", credentials=dict(username="fixture-user", password=PASSWORD))
            elif self.path == "/v1/auth/logout":
                assert data == {}
                reply = {}
            else:
                raise AssertionError("Unexpected direct request, including unproxied /health")
        response = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


@contextmanager
def local_api():
    with ThreadingHTTPServer(("127.0.0.1", 0), Api) as api:
        api.calls, api.devices, api.catalog = [], set(), []
        thread = threading.Thread(target=api.serve_forever)
        thread.start()
        try:
            yield api
        finally:
            api.shutdown()
            thread.join()


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def frame(data):
    return len(data).to_bytes(4, "big") + data


def probe_engine(engine, config):
    # Exercise the actual network stack. A loopback peer only observes the
    # start of TLS. It never authenticates or receives application traffic.
    with socket.socket() as gateway:
        gateway.bind(("127.0.0.1", 0))
        gateway.listen()
        gateway.settimeout(15)
        destination = f"127.0.0.1:{gateway.getsockname()[1]}".encode()
        listener = f"127.0.0.1:{free_port()}".encode()
        config = config.replace(b"192.0.2.1:443", destination).replace(b"127.0.0.1:1081", listener)
        with subprocess.Popen([engine, "--dexgram-stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                proc.stdin.write(frame(config))
                proc.stdin.flush()
                peer, _ = gateway.accept()
                with peer:
                    peer.settimeout(5)
                    assert peer.recv(1) == b"\x16", "Expected a TLS handshake"
                stdout, stderr = proc.communicate(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
        assert proc.returncode == 0 and not any(value in stdout + stderr for value in PRIVATE)
        events = stdout.splitlines()
        assert events[:2] == [b"DGTT/2", b"ACCEPTED"]
        assert b"WAIT" in events and b"CONNECTED" not in events


def probe_quic(engine, config):
    # Keep both ports open and ignore UDP. The managed engine must report
    # the failed probe without taking the TCP path behind the CLI's back.
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        udp.bind(tcp.getsockname())
        udp.settimeout(10)
        destination = f"127.0.0.1:{tcp.getsockname()[1]}".encode()
        listener = f"127.0.0.1:{free_port()}".encode()
        config = config.replace(b"http2", b"http3").replace(b"192.0.2.1:443", destination)
        config = config.replace(b"127.0.0.1:1081", listener)
        with subprocess.Popen([engine, "--dexgram-stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            timeout = threading.Timer(25, proc.kill)
            timeout.start()
            try:
                proc.stdin.write(frame(config))
                proc.stdin.flush()
                packet = udp.recv(65535)
                assert len(packet) >= 1200 and packet[0] & 0xC0 == 0xC0, "Expected QUIC Initial"
                events = []
                for line in proc.stdout:
                    events.append(line.strip())
                    if line.startswith(b"STOP "):
                        break
                stdout, stderr = proc.communicate(timeout=10)
            finally:
                timeout.cancel()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
        assert proc.returncode == 0
        assert not any(value in stdout + stderr + b"".join(events) for value in PRIVATE)
        assert events[:2] == [b"DGTT/2", b"ACCEPTED"]
        assert events[-1] == b"STOP 6" and b"CONNECTED" not in events
        assert not select.select([tcp], [], [], 0)[0], "Unexpected TCP fallback in HTTP/3 mode"


def check_windows_bundle(cli, engine, elevated):
    # An empty account stops the CLI after the engine handshake, before login.
    # Check that the CLI can hold the verified file while the engine loads it.
    env = os.environ.copy()
    for key in ["DEXGRAM_BACKEND_URL", "DEXGRAM_PIN_PRIMARY", "DEXGRAM_PIN_BACKUP"]:
        env.pop(key, None)

    def reject(executable, diagnostic):
        run = subprocess.run([executable, "connect", "CA", "--account-stdin"],
                             input=b"", env=env, capture_output=True, timeout=20)
        assert run.returncode == 1 and not run.stdout
        assert diagnostic in run.stderr, run.stderr.decode(errors="replace")

    reject(cli, b"16 digits" if elevated else b"administrator")
    with tempfile.TemporaryDirectory() as tmp:
        isolated = Path(tmp) / cli.name
        shutil.copyfile(cli, isolated)
        shutil.copyfile(engine, Path(tmp) / engine.name)
        reject(isolated, b"Cannot open wintun.dll")
        (Path(tmp) / "wintun.dll").write_bytes(b"invalid")
        reject(isolated, b"Invalid wintun.dll")


def validate_tun(cli, engine, socks):
    # Never send a valid frame to the privileged runtime in CI. The offline
    # validator uses the same parser and policy without opening an interface.
    tun = socks.partition(b"[listener.socks]")[0] + b'''[listener.tun]
device_name = ""
included_routes = ["0.0.0.0/0", "2000::/3"]
excluded_routes = ["0.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"]
change_system_dns = true
'''
    wintun = tun.replace(b'device_name = ""', b'device_name = "DexGram VPN"')
    expected = wintun if os.name == "nt" else tun
    for data, valid in [
        (tun, os.name != "nt"), (wintun, sys.platform != "darwin"),
        (expected.replace(b"http2", b"http3"), True),
        (expected.replace(b"http2", b"auto"), False),
        (expected.replace(b"http2", b"invalid"), False),
        (socks, False),
        (expected.replace(b"skip_verification = false", b"skip_verification = true"), False),
        (expected.replace(b"change_system_dns = true", b"change_system_dns = false"), False),
        (expected.replace(b"killswitch_enabled = true", b"killswitch_enabled = false"), False),
        (expected.replace(b"2000::/3", b"::/0"), False),
        (expected.replace(b"10.0.0.0/8", b"10.0.0.0/7"), False),
        (expected + b'use_existing = true\n', False),
        (expected + b'bound_if = "external"\n', False),
        (expected + b'netns = "outside"\n', False),
        (b'ssl_session_cache_path = "fixture-private"\n' + expected, False),
        (b'dns_upstreams = ["192.0.2.1:53"]\n' + expected, False),
    ]:
        run = subprocess.run([engine, "--dexgram-validate-tun"], input=frame(data),
                             capture_output=True, timeout=15)
        assert (run.returncode == 0) == valid
        assert run.stdout.splitlines() == ([b"DGTT/2 TUN", b"ACCEPTED"] if valid else [b"DGTT/2 TUN"])
        assert not any(value in run.stderr for value in PRIVATE)
    for args in [["--dexgram-validate"], ["--dexgram-stdin"], ["--dexgram-validate-tun", "-s"]]:
        run = subprocess.run([engine, *args], input=frame(expected), capture_output=True, timeout=15)
        assert run.returncode != 0 and b"ACCEPTED" not in run.stdout
        assert not any(value in run.stdout + run.stderr for value in PRIVATE)

    # EOF immediately after preflight cannot start a listener or install a driver.
    run = subprocess.run([engine, "--dexgram-tun"], input=b"", capture_output=True, timeout=15)
    assert run.returncode != 0
    if os.name == "nt":
        dll = engine.with_name("wintun.dll")
        assert hashlib.sha256(dll.read_bytes()).hexdigest() == (
            "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce")
        assert b"Prebuilt Binaries License" in engine.with_name("Wintun-LICENSE.txt").read_bytes()
        assert run.stdout.splitlines() in ([b"DGTT/2 TUN"], [b"ADMIN"])
        if cli.parent == engine.parent:
            check_windows_bundle(cli, engine, run.stdout.splitlines() == [b"DGTT/2 TUN"])
    elif sys.platform == "darwin":
        assert not engine.with_name("wintun.dll").exists()
        assert run.stdout.splitlines() == ([b"DGTT/2 TUN"] if os.geteuid() == 0 else [b"ADMIN"])
    else:
        assert run.stdout.splitlines() == [b"UNSUPPORTED"]


def validate_engine(cli, engine):
    # The real build runs the upstream TOML parser without starting a tunnel.
    config = b'''loglevel = "info"
vpn_mode = "general"
killswitch_enabled = true
exclusions = []
[endpoint]
hostname = "fixture.test"
addresses = ["192.0.2.1:443"]
username = "fixture-user"
password = "fixture-password"
upstream_protocol = "http2"
skip_verification = false
has_ipv6 = true
[listener.socks]
address = "127.0.0.1:1081"
'''

    for data, valid in [
        (frame(config), True), (frame(config + b"#" + b"x" * 65536), True),
        (frame(config.replace(b"http2", b"http3")), True),
        (frame(config.replace(b"http2", b"auto")), False),
        (frame(config)[:-1], False), (frame(b""), False), (b"\xff" * 4, False),
        (frame(b"fixture-private"), False),
        (frame(config.replace(b"false", b"true")), False),
        (frame(config.replace(b"127.0.0.1", b"0.0.0.0")), False),
        (frame(b'ssl_session_cache_path = "fixture-private"\n' + config), False),
    ]:
        run = subprocess.run([engine, "--dexgram-validate"], input=data, capture_output=True, timeout=15)
        assert (run.returncode == 0) == valid
        assert run.stdout.splitlines() == ([b"DGTT/2", b"ACCEPTED"] if valid else [b"DGTT/2"])
        assert not any(value in run.stderr for value in PRIVATE)
    validate_tun(cli, engine, config)
    probe_engine(engine, config)
    probe_quic(engine, config)
    print("Bundled TrustTunnel configuration, preflight, loopback TLS, QUIC failure and shutdown passed.")


def exercise(cli, fixture, api, home, engine=None, credentials=False):
    env = os.environ.copy()
    env.update(HOME=str(home), LOCALAPPDATA=str(home), NO_PROXY="*",
               DEXGRAM_BACKEND_URL=f"http://127.0.0.1:{api.server_port}")
    for key in ["DEXGRAM_PIN_PRIMARY", "DEXGRAM_PIN_BACKUP"]:
        env.pop(key, None)

    def verify(args, code, stdout, stderr, expected):
        assert not any(value in stdout + stderr for value in PRIVATE), "Private output detected"
        assert code == expected, (args, code, stderr.decode(errors="replace"))
        return stdout

    def run(*args, expected=0, diagnostic=None, account=None, environment=env):
        if account is None:
            account = ACCOUNT if "--account-stdin" in args else b""
        proc = subprocess.run([cli, *args], env=environment, input=account, capture_output=True, timeout=30)
        output = verify(args, proc.returncode, proc.stdout, proc.stderr, expected)
        if diagnostic:
            assert diagnostic in proc.stderr, (args, proc.stderr.decode(errors="replace"))
        return output

    def status():
        return json.loads(run("status", "--json"))

    def advance(port):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as control:
            control.sendall(b"next")

    def wait_for(state, proc):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            reply = status()
            if reply["state"] == state:
                return reply
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        raise AssertionError(f"Did not observe {state}")

    @contextmanager
    def foreground(args):
        with subprocess.Popen([cli, *args], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                if "--account-stdin" in args:
                    proc.stdin.write(ACCOUNT)
                proc.stdin.close()
                proc.stdin = None
                yield proc
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    assert status() == DISCONNECTED
    api.catalog = [server("one.test")]
    if credentials:
        # A separate credential for this ephemeral origin keeps the user's
        # production account out of the test. Never replace an existing entry.
        assert not run("list", "--json", expected=1, diagnostic=b"No personal account saved")
        try:
            run("login", "--account-stdin", account=b"0123-4567 8901-2345\r\n")
            assert json.loads(run("profile", "--json")) == {
                "version": 1, "scope": "personal", "account": "configured",
                "protocolPreference": "auto", "storage": "keyring",
            }
            assert api.calls == ["/v1/auth/account-id", "/v1/auth/logout"]
            api.calls.clear()
            run("login", "--account-stdin", account=REJECTED, expected=1, diagnostic=b"401")
            assert not run("list", "--json", "--account-stdin", account=REJECTED,
                           expected=1, diagnostic=b"401")
            assert api.calls == ["/v1/auth/account-id"] * 2
            api.calls.clear()
            other = dict(env, DEXGRAM_BACKEND_URL=f"http://127.0.0.1:{free_port()}")
            assert not run("list", "--json", expected=1, diagnostic=b"No personal account saved",
                           environment=other)
            saved = run("servers", "CA", "--json", diagnostic=b"Using the saved")
            assert json.loads(saved)["servers"][0]["domain"] == "one.test"
            assert api.calls == ["/v1/auth/account-id", "/v1/vpn/servers", "/v1/auth/logout"]
            assert not api.devices and not list(home.rglob("device-id"))
            api.calls.clear()
        finally:
            run("logout")
        assert b"No saved account" in run("logout")
        assert json.loads(run("profile", "--json")) == {
            "version": 1, "scope": "personal", "account": "missing", "protocolPreference": "auto",
        }
        assert not run("list", "--json", expected=1, diagnostic=b"No personal account saved")
        assert not api.calls
    catalog = json.loads(run("servers", "ca", "--city", "Québec", "--account-stdin", "--json"))
    assert catalog == {"version": 1, "servers": [
        dict(country="CA", city="Québec", domain="one.test", loadRate=1, premiumOnly=False)]}
    assert api.calls == ["/v1/auth/account-id", "/v1/vpn/servers", "/v1/auth/logout"]
    assert not list(home.rglob("device-id"))
    assert not run("list", "FR", "--account-stdin", "--json", expected=1)
    api.calls.clear()
    run("check", "CA", "--client", cli, "--account-stdin", expected=1)
    assert not api.calls, "An incompatible engine must fail before login"
    if engine:
        # A bundle must find its companion without an override. The empty
        # selection stops after handshake and catalog, before any tunnel.
        options = [] if cli.parent == engine.parent else ["--client", engine]
        if not options:
            run("connect", "CA", "--account-stdin", expected=1, diagnostic=b"built-in DexGram API")
            run("connect", "CA", "--tun", "--account-stdin", expected=1, diagnostic=b"built-in DexGram API")
            assert not api.calls and not list(home.rglob("device-id"))
        run("check", "FR", "--account-stdin", *options, expected=1)
        assert api.calls == ["/v1/auth/account-id", "/v1/vpn/servers", "/v1/auth/logout"]
        assert status() == DISCONNECTED
        api.calls.clear()
    tunnel = ["--client", fixture, "--account-stdin"]
    run("check", "FR", *tunnel, expected=1)
    assert not api.devices and not list(home.rglob("device-id"))
    api.calls.clear()
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        run("check", "CA", *tunnel, "--port", str(busy.getsockname()[1]), expected=1)
    assert not api.calls, "A busy port must fail before login"

    # Hold the session in a request so the owner cannot exit or rewrite
    # its snapshot between the damaged read and the stop request.
    received, resume = threading.Event(), threading.Event()
    api.pause_catalog = (received, resume)
    args = ["connect", "CA", "--socks5", *tunnel, "--port", str(free_port())]
    with foreground(args) as proc:
        try:
            assert received.wait(10), "Missing catalog request"
            snapshot, = home.rglob("status.json")
            snapshot.write_bytes(b'{"version":1,"state":')
            assert json.loads(run("status", "--json", expected=1))["state"] == "unavailable"
            assert b"Disconnecting." in run("disconnect")
            assert status()["state"] == "stopping"
        finally:
            resume.set()
            del api.pause_catalog
        stdout, stderr = proc.communicate(timeout=10)
        verify(args, proc.returncode, stdout, stderr, 1)
        assert b"Connection cancelled" in stderr
    assert api.calls == ["/v1/auth/account-id", "/v1/vpn/servers", "/v1/auth/logout"]
    assert status() == DISCONNECTED and not api.devices and not list(home.rglob("device-id"))

    # A terminal event can arrive during /health or while closing the pipe.
    # The cause must survive both a successful and a failed HTTP response.
    for domain in ["auth.test", "late-auth.test"]:
        api.catalog = [server(domain), server("alternate.test", 2)]
        api.calls.clear()
        run("check", "CA", *tunnel, expected=1, diagnostic=b"VPN authentication failed")
        assert api.calls.count("/v1/vpn/token") == 1
        assert status() == DISCONNECTED

    for domain, result, flags in [
        ("tcp-only.test", 0, ["--server", "tcp-only.test"]),
        ("tcp-only.test", 1, ["--server", "tcp-only.test", "--protocol", "http3"]),
        ("forced-tcp.test", 0, ["--protocol", "http2"]),
        ("one.test", 0, ["--protocol", "auto"]),
        ("one.test", 0, []), ("ipv4.test", 0, ["--ipv4-only"]),
        ("unreachable.test", 0, []), ("unreachable.test", 1, ["--server", "unreachable.test"]),
        ("certificate.test", 1, []), ("unhealthy.test", 1, []), ("malformed.test", 1, []),
    ]:
        api.calls.clear()
        api.catalog = [server(domain), server("alternate.test", 2)]
        run("check", "CA", *tunnel, *flags, expected=result)
        assert api.calls == ["/v1/auth/account-id", "/v1/vpn/servers", "/v1/vpn/token", "/v1/auth/logout"]
        assert status() == DISCONNECTED

    device, = home.rglob("device-id")
    config = device.with_name("config.toml")
    with config.open("x", encoding="utf-8") as settings:
        config.chmod(0o600)
        settings.write('protocol = "invalid"\n')
    api.calls.clear()
    run("check", "CA", *tunnel, expected=1, diagnostic=b"Invalid config.toml")
    assert not api.calls
    for choice, domain, result, flags in [
        ("http2", "forced-tcp.test", 0, []),
        ("http2", "one.test", 0, ["--protocol", "http3"]),
        ("http3", "tcp-only.test", 1, []),
        ("http3", "tcp-only.test", 0, ["--protocol", "auto"]),
        ("auto", "tcp-only.test", 0, []),
    ]:
        api.catalog = [server(domain)]
        text = f'protocol = "{choice}"\n'
        config.write_text(text, encoding="utf-8")
        run("check", "CA", *tunnel, *flags, expected=result)
        assert config.read_text(encoding="utf-8") == text
    config.unlink()

    api.catalog = [server("tcp-only.test")]
    api.calls.clear()
    with foreground(["connect", "--socks5", *tunnel, "--port", str(free_port())]) as proc:
        connected = wait_for("connected", proc)
        assert b"http2" in run("status")
        assert connected["server"]["domain"] == "tcp-only.test" and "protocol" not in connected
        run("disconnect")
        stdout, stderr = proc.communicate(timeout=10)
        verify(["connect"], proc.returncode, stdout, stderr, 0)
        assert stderr.count(b"Retrying the same server over HTTP/2") == 1
        assert api.calls.count("/v1/vpn/token") == 1
    api.catalog = [server("recovery.test")]
    port = free_port()
    args = ["connect", "Québec", "--socks5", *tunnel, "--port", str(port)]
    with foreground(args) as proc:
        connected = wait_for("connected", proc)
        assert b"http3" in run("status")
        assert "protocol" not in connected
        assert connected["version"] == 1 and connected["server"]["domain"] == "recovery.test"
        assert connected["connection"] == {"mode": "socks5", "port": port}
        advance(port)
        assert "connection" not in wait_for("recovering", proc)
        advance(port)
        assert wait_for("connected", proc) == connected
        api.calls.clear()
        run("check", "CA", *tunnel, expected=1)
        assert not api.calls
        run("disconnect")
        stdout, stderr = proc.communicate(timeout=10)
        verify(args, proc.returncode, stdout, stderr, 0)
        assert stderr.count(b"Verifying traffic") == 2
        assert stderr.count(b"Ctrl+C") == 1 and b"second terminal" in stderr
    assert status() == DISCONNECTED
    api.catalog = [server("one.test")]
    # Under a compatibility wrapper the subprocess is not the actual CLI.
    if os.name == "nt" or fixture.suffix != ".exe":
        port = free_port()
        args = ["connect", "CA", "--socks5", *tunnel, "--port", str(port)]
        with foreground(args) as proc:
            wait_for("connected", proc)
            with socket.create_connection(("127.0.0.1", port), timeout=3):
                pass
            proc.kill()
            proc.wait(timeout=5)
        assert status() == DISCONNECTED
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=3):
                    time.sleep(0.1)
            except ConnectionRefusedError:
                break
        else:
            raise AssertionError("Orphaned proxy after CLI exit")
    if os.name == "posix" and fixture.suffix != ".exe":
        args = ["connect", "CA", "--socks5", *tunnel, "--port", str(free_port())]
        with foreground(args) as proc:
            wait_for("connected", proc)
            proc.send_signal(signal.SIGINT)
            stdout, stderr = proc.communicate(timeout=10)
            verify(args, proc.returncode, stdout, stderr, 0)
        assert status() == DISCONNECTED
    assert len(api.devices) == 1
    assert len(list(home.rglob("device-id"))) == 1
    if credentials:
        device = next(home.rglob("device-id"))
        original = device.read_bytes()
        try:
            run("login", "--account-stdin")
            run("check", "CA", "--client", fixture, diagnostic=b"Using the saved")
            args = ["connect", "CA", "--socks5", "--client", fixture, "--port", str(free_port())]
            with foreground(args) as proc:
                wait_for("connected", proc)
                api.calls.clear()
                assert b"Saved account removed" in run("logout")
                assert status()["state"] == "connected"
                assert not run("list", "--json", expected=1, diagnostic=b"No personal account saved")
                run("disconnect")
                stdout, stderr = proc.communicate(timeout=10)
                verify(args, proc.returncode, stdout, stderr, 0)
                assert b"Using the saved" in stderr
                assert not api.calls
        finally:
            run("logout")
        assert device.read_bytes() == original and len(api.devices) == 1
        assert status() == DISCONNECTED
        print("Native login, per-origin storage, account reuse and offline logout passed.")
    for path in home.rglob("*"):
        if path.is_file():
            assert not any(value in path.read_bytes() for value in PRIVATE)
    print("Catalog, provisioning, SOCKS5, fallback, recovery and disconnect passed.")


def main():
    if not __debug__:
        raise SystemExit("Run the CLI checks with Python assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--engine", type=Path)
    parser.add_argument("--credentials", action="store_true",
                        help="Exercise the native credential store with a temporary loopback login")
    args = parser.parse_args()
    engine = args.engine.resolve() if args.engine else None
    if engine:
        validate_engine(args.cli.resolve(), engine)
    with tempfile.TemporaryDirectory() as home, local_api() as api:
        exercise(args.cli.resolve(), args.fixture.resolve(), api, Path(home).resolve(), engine,
                 args.credentials)


if __name__ == "__main__":
    main()
