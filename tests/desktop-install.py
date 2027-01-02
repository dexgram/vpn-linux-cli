#!/usr/bin/env python3
"""Install, upgrade and remove the desktop on a clean hosted runner."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

from native import ACCOUNT, DISCONNECTED, PRIVATE, local_api


def run(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, timeout=180).stdout


def exercise(package, api, portable):
    env = dict(os.environ, DEXGRAM_BACKEND_URL=f"http://127.0.0.1:{api.server_port}")

    def account(executable, *args, number=b""):
        reply = subprocess.run([executable, *args], env=env, input=number, timeout=30,
                               capture_output=True)
        assert not any(secret in reply.stdout + reply.stderr for secret in PRIVATE)
        assert reply.returncode == 0, (args, reply.returncode, reply.stderr)
        return reply.stdout

    def profile(executable):
        return json.loads(account(executable, "profile", "--json"))["account"]

    windows = sys.platform == "win32"
    if windows:
        app = Path(os.environ["ProgramFiles"]) / "DexGram VPN"
        state = Path(os.environ["LOCALAPPDATA"]) / "DexGram VPN"
        cli = app / "dexgram-vpn.exe"
        gui = app / "dexgram-vpn-gui.exe"
        quiet = ("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-")
        install = (package, *quiet)
    else:
        if Path("/dev/console").stat().st_uid != os.getuid() or os.getuid() < 501:
            raise SystemExit("Installer tests require an active macOS console login.")
        app = Path("/Applications/DexGram VPN.app")
        helper = Path("/Library/PrivilegedHelperTools/com.dexgram.VPN")
        state = Path.home() / "Library/Application Support/DexGram VPN"
        cli = app / "Contents/MacOS/dexgram-vpn"
        gui = cli.with_name("dexgram-vpn-gui")
        install = ("sudo", "-n", "/usr/sbin/installer", "-pkg", package, "-target", "/")
        assert not helper.exists()
    assert not app.exists() and not state.exists()
    settings = state / "gui.toml"
    override = b'language = "fr"\n'
    device = state / "device-id"
    identifier = str(uuid.uuid4()).encode("ascii")
    for upgrade in (False, True):
        run(*install)
        assert gui.is_file() and cli.is_file()
        if windows:
            assert not (app / "setup-pending").exists()
            assert json.loads(run(cli, "service", "status", "--json")) == {
                "version": 1, "state": "running"
            }
            run(cli, "service", "verify-owner")
            rollback = subprocess.run([cli, "service", "unregister"], capture_output=True, timeout=30)
            assert rollback.returncode == 1 and b"No pending desktop setup" in rollback.stderr
            rejected = subprocess.run([cli, "--uninstall"], capture_output=True, timeout=30)
            assert rejected.returncode == 1 and b"Installed apps" in rejected.stderr
        else:
            run("/usr/bin/codesign", "--verify", "--deep", "--strict", app)
            run("sudo", "-n", helper / "remove", "check")
        assert json.loads(run(cli, "status", "--json")) == DISCONNECTED
        if upgrade:
            assert settings.read_bytes() == override
            assert device.read_bytes() == identifier
        else:
            assert profile(cli) == "missing"
            account(cli, "login", "--account-stdin", number=ACCOUNT)
            assert api.calls == ["/v1/auth/account-id", "/v1/auth/logout"]
            settings.write_bytes(override)
            settings.chmod(0o600)
            for marker in ("desktop.lock", "desktop.show"):
                (state / marker).touch(mode=0o600, exist_ok=False)
            device.write_bytes(identifier)
            device.chmod(0o600)
        assert profile(cli) == "configured"
    api.calls.clear()
    if windows:
        run(app / "unins000.exe", *quiet)
        # Inno's last helper can still be deleting the uninstaller itself.
        deadline = time.monotonic() + 15
        while app.exists():
            if time.monotonic() >= deadline:
                raise AssertionError("The Windows installer directory was not removed.")
            time.sleep(0.1)
        assert subprocess.run(["sc.exe", "query", "DexGramVPN"], capture_output=True,
                              timeout=30).returncode == 1060
    else:
        run(cli, "disconnect")
        run(cli, "--uninstall")
        run("sudo", "-n", helper / "remove", "uninstall")
        assert not helper.exists() and not Path("/var/run/com.dexgram.VPN.sock").exists()
        assert not Path("/Library/LaunchDaemons/com.dexgram.VPN.plist").exists()
    assert not app.exists() and not state.exists()
    assert profile(portable) == "missing"
    assert not api.calls, "Removal and profile checks must remain local"


def main():
    if not __debug__ or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Desktop removal tests require a disposable GitHub-hosted runner.")
    directory, version, platform, arch = sys.argv[1:]
    if (platform, sys.platform) not in {("windows", "win32"), ("macos", "darwin")}:
        raise SystemExit("Run this test on the target platform.")
    suffix = "-setup.exe" if platform == "windows" else ".pkg"
    name = f"dexgram-vpn-{version}-{platform}-{arch}{suffix}"
    package = Path(directory).resolve() / name
    assert list(package.parent.iterdir()) == [package] and package.stat().st_size > 0
    with package.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    binary = "dexgram-vpn.exe" if platform == "windows" else "dexgram-vpn"
    portable = Path(f"dexgram-vpn-{platform}-{arch}").resolve() / binary
    assert portable.is_file()
    with local_api() as api:
        exercise(package, api, portable)
    with package.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
    package.with_name(name + ".sha256").write_bytes(f"{digest}  {name}\n".encode("ascii"))
    print(f"Desktop installer lifecycle passed for {name}.")


if __name__ == "__main__":
    main()
