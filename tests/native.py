#!/usr/bin/env python3
"""Exercise a native CLI against an isolated API and a test-only SOCKS5 peer."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ACCOUNT = b"0123456789012345\n"
TOKEN = "fixture.session"
PASSWORD = 'fixture-"password\\é'
PRIVATE = (ACCOUNT.strip(), TOKEN.encode(), b"fixture-private", b"fixture-user", b"password", b"192.0.2.")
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
            assert data == {"accountId": ACCOUNT.decode().strip()} and not bearer
            reply = {"token": TOKEN}
        else:
            assert bearer == f"Bearer {TOKEN}"
            if self.path == "/v1/vpn/servers":
                assert self.command == "GET" and data is None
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
        assert events[:2] == [b"DGTT/1", b"ACCEPTED"]
        assert b"WAIT" in events and b"CONNECTED" not in events


def validate_engine(engine):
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
        (frame(config)[:-1], False), (frame(b""), False), (b"\xff" * 4, False),
        (frame(b"fixture-private"), False),
        (frame(config.replace(b"false", b"true")), False),
        (frame(config.replace(b"127.0.0.1", b"0.0.0.0")), False),
        (frame(b'ssl_session_cache_path = "fixture-private"\n' + config), False),
    ]:
        run = subprocess.run([engine, "--dexgram-validate"], input=data, capture_output=True, timeout=15)
        assert (run.returncode == 0) == valid
        assert run.stdout.splitlines() == ([b"DGTT/1", b"ACCEPTED"] if valid else [b"DGTT/1"])
        assert not any(value in run.stderr for value in PRIVATE)
    probe_engine(engine, config)
    print("Bundled TrustTunnel configuration, loopback TLS and shutdown passed.")


def exercise(cli, fixture, api, home, engine=None):
    env = os.environ.copy()
    env.update(HOME=str(home), LOCALAPPDATA=str(home), NO_PROXY="*",
               DEXGRAM_BACKEND_URL=f"http://127.0.0.1:{api.server_port}")
    for key in ["DEXGRAM_PIN_PRIMARY", "DEXGRAM_PIN_BACKUP"]:
        env.pop(key, None)

    def verify(args, code, stdout, stderr, expected):
        assert not any(value in stdout + stderr for value in PRIVATE), "Private output detected"
        assert code == expected, (args, code, stderr.decode(errors="replace"))
        return stdout

    def run(*args, expected=0, diagnostic=None):
        proc = subprocess.run([cli, *args], env=env, input=ACCOUNT, capture_output=True, timeout=30)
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

    # A terminal event can arrive during /health or while closing the pipe.
    # The cause must survive both a successful and a failed HTTP response.
    for domain in ["auth.test", "late-auth.test"]:
        api.catalog = [server(domain), server("alternate.test", 2)]
        api.calls.clear()
        run("check", "CA", *tunnel, expected=1, diagnostic=b"VPN authentication failed")
        assert api.calls.count("/v1/vpn/token") == 1
        assert status() == DISCONNECTED

    for domain, result, flags in [
        ("one.test", 0, []), ("ipv4.test", 0, ["--ipv4-only"]),
        ("unreachable.test", 0, []), ("unreachable.test", 1, ["--server", "unreachable.test"]),
        ("certificate.test", 1, []), ("unhealthy.test", 1, []), ("malformed.test", 1, []),
    ]:
        api.calls.clear()
        api.catalog = [server(domain), server("alternate.test", 2)]
        run("check", "CA", *tunnel, *flags, expected=result)
        assert api.calls == ["/v1/auth/account-id", "/v1/vpn/servers", "/v1/vpn/token", "/v1/auth/logout"]
        assert status() == DISCONNECTED

    api.catalog = [server("recovery.test")]
    port = free_port()
    args = ["connect", "Québec", *tunnel, "--port", str(port)]
    with foreground(args) as proc:
        connected = wait_for("connected", proc)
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
    assert status() == DISCONNECTED
    api.catalog = [server("one.test")]
    # Under a compatibility wrapper the subprocess is not the actual CLI.
    if os.name == "nt" or fixture.suffix != ".exe":
        port = free_port()
        args = ["connect", "CA", *tunnel, "--port", str(port)]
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
        args = ["connect", "CA", *tunnel, "--port", str(free_port())]
        with foreground(args) as proc:
            wait_for("connected", proc)
            proc.send_signal(signal.SIGINT)
            stdout, stderr = proc.communicate(timeout=10)
            verify(args, proc.returncode, stdout, stderr, 0)
        assert status() == DISCONNECTED
    assert len(api.devices) == 1
    assert len(list(home.rglob("device-id"))) == 1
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
    args = parser.parse_args()
    engine = args.engine.resolve() if args.engine else None
    if engine:
        validate_engine(engine)
    with tempfile.TemporaryDirectory() as home, ThreadingHTTPServer(("127.0.0.1", 0), Api) as api:
        api.calls = []
        api.devices = set()
        thread = threading.Thread(target=api.serve_forever)
        thread.start()
        try:
            exercise(args.cli.resolve(), args.fixture.resolve(), api, Path(home).resolve(), engine)
        finally:
            api.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
