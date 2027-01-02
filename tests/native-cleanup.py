#!/usr/bin/env python3
"""Exercise installation and full removal on a disposable hosted runner only."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from native import ACCOUNT, DISCONNECTED, PRIVATE, free_port, local_api, server


def exercise(source, fixture, temporary):
    windows = sys.platform == "win32"
    bundle = temporary / source.name
    shutil.copytree(source, bundle)
    cli = bundle / ("dexgram-vpn.exe" if windows else "dexgram-vpn")
    home = temporary / "home"
    home.mkdir()
    profile = (home if windows else home / "Library/Application Support") / "DexGram VPN"
    env = dict(os.environ, HOME=str(home), LOCALAPPDATA=str(home))
    env.pop("DEXGRAM_BACKEND_URL", None)

    def run(*args, expected=0, input_bytes=b"", executable=cli):
        result = subprocess.run([executable, *args], env=env, input=input_bytes,
                                capture_output=True, timeout=100)
        assert not any(secret in result.stdout + result.stderr for secret in PRIVATE)
        assert result.returncode == expected, (args, result.returncode, result.stderr)
        return result.stdout

    def status():
        return json.loads(run("status", "--json"))

    installed = False
    assert not profile.exists()
    rejected = subprocess.run([cli, "connect", "--tun", "--require-service", "FR", "--account-stdin"],
                              env=env, input=b"", capture_output=True, timeout=10)
    assert rejected.returncode == 1 and b"protected VPN service is missing" in rejected.stderr
    assert not profile.exists(), "A missing service must not start a foreground VPN"
    if windows:
        service_dir = Path(os.environ["ProgramFiles"]) / "DexGram VPN"
        assert not service_dir.exists()
        assert b"not installed" in run("service", "status")
        assert json.loads(run("service", "status", "--json")) == {"version": 1, "state": "absent"}
    with local_api() as api:
        api.catalog = [server("ca.test")]
        proxy = None
        try:
            if windows:
                # An incomplete update must not leave a registered service
                # or a half-populated machine directory.
                manual = bundle / "native-cli.md"
                manual.write_bytes(b"modified")
                run("service", "install", expected=1)
                assert not service_dir.exists()
                assert b"not installed" in run("service", "status")
                shutil.copyfile(source / manual.name, manual)
                run("service", "install")
                installed = True
                assert (service_dir / cli.name).is_file()
                assert b"Running" in run("service", "status")
                assert json.loads(run("service", "status", "--json")) == {"version": 1, "state": "running"}
                assert status() == DISCONNECTED
                run("service", "install", expected=1)
                run("disconnect")
                run("service", "stop")
                assert json.loads(run("status", "--json", expected=1))["state"] == "unavailable"
                run("service", "start")
                assert status() == DISCONNECTED
                run("service", "uninstall")
                installed = False
                assert not service_dir.exists()
                # The installed CLI may be the only copy the user still has.
                # A deferred deletion must not target a future reinstall.
                run("service", "install")
                installed = True
                installed_cli = service_dir / cli.name
                run("service", "purge", executable=installed_cli, expected=1)
                assert b"Running" in run("service", "status")
                run("service", "uninstall", executable=installed_cli, expected=1)
                run("--uninstall", executable=installed_cli)
                installed = False
                assert cli.is_file() and not service_dir.exists()
                run("service", "install")
                installed = True
            env["DEXGRAM_BACKEND_URL"] = f"http://127.0.0.1:{api.server_port}"
            if windows:
                run("connect", "CA", "--account-stdin", input_bytes=ACCOUNT, expected=1)
                assert not api.calls, "Service must refuse a custom backend"
            run("login", "--account-stdin", input_bytes=ACCOUNT)
            run("list", "--json")
            # Uninstall from the extracted copy while an installed CLI still
            # has its executable mapped and holds the personal session lock.
            foreground = service_dir / cli.name if windows else cli
            proxy = subprocess.Popen(
                [foreground, "connect", "CA", "--socks5", "--port", str(free_port()), "--client", fixture],
                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            deadline = time.monotonic() + 30
            while status()["state"] != "connected":
                assert proxy.poll() is None and time.monotonic() < deadline
                time.sleep(0.1)
            assert (profile / "device-id").is_file()
            if windows:
                run("service", "uninstall", expected=1)
                assert b"Running" in run("service", "status")
            (profile / "mine.txt").write_text("keep", encoding="utf-8")
            (bundle / "mine.txt").write_text("keep", encoding="utf-8")
            (bundle / "native-cli.md").write_text("edited", encoding="utf-8")
            backend = env.pop("DEXGRAM_BACKEND_URL")
            run("--uninstall")
            installed = False
            out, err = proxy.communicate(timeout=15)
            assert proxy.returncode == 0 and not any(item in out + err for item in PRIVATE)
            assert [item.name for item in profile.iterdir()] == ["mine.txt"]
            assert (bundle / "mine.txt").read_text(encoding="utf-8") == "keep"
            assert (bundle / "native-cli.md").read_text(encoding="utf-8") == "edited"
            assert not cli.exists() and not (bundle / "dexgram-bundle.json").exists()
            if windows:
                assert not service_dir.exists()
                assert b"not installed" in run("service", "status", executable=source / cli.name)
            env["DEXGRAM_BACKEND_URL"] = backend
            api.calls.clear()
            run("list", "--json", executable=source / cli.name, expected=1)
            assert not api.calls, "Uninstall must forget the login even after changing API origins"
        finally:
            if proxy is not None and proxy.poll() is None:
                run("disconnect", executable=source / cli.name)
                proxy.wait(timeout=15)
            if installed:
                run("service", "uninstall", executable=source / cli.name)


if __name__ == "__main__":
    if not __debug__ or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Full cleanup tests require a disposable GitHub-hosted runner.")
    if sys.platform not in ("win32", "darwin"):
        raise SystemExit("This test requires a native Windows or macOS build.")
    with tempfile.TemporaryDirectory() as temp:
        exercise(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(temp).resolve())
    print("Native service lifecycle and full cleanup passed.")
