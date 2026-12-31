#!/usr/bin/env python3
"""Stage a checksum-verified TrustTunnelClient tree for Windows or macOS."""
import argparse
import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import tarfile
import urllib.request
import zipfile

EXTENSION = Path(__file__).resolve().parents[1] / "packaging" / "trusttunnel"
CLIENT = (
    "https://codeload.github.com/TrustTunnel/TrustTunnelClient/tar.gz/refs/tags/v1.3.0",
    "2f7fffe56f82dafe18919ab44e6c7a059a29184385ff02b90332f636121cf117",
)
PROVIDER = (
    "https://github.com/AdguardTeam/NativeLibsCommon/releases/download/v8.2.1/conanfiles.tar.gz",
    "b9b7e4cf1debe129bde00593b44133138a06d0a3b0c9e65010332f28a01bd763",
)
COMMON = (
    "https://codeload.github.com/AdguardTeam/NativeLibsCommon/tar.gz/refs/tags/v8.2.1",
    "f072327bb9f85c6737e0fb511bfc0bc0d132c5979f9b041d4e9da3195f41489c",
)
DNS = (
    "https://codeload.github.com/AdguardTeam/DnsLibs/tar.gz/refs/tags/v2.11.0-alpha.2",
    "407d0f3d069121f3509bb9fb749dff114b62b6f7bb04f5a245169ddca7831b78",
)
WINTUN = (
    "https://www.wintun.net/builds/wintun-0.14.1.zip",
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
)


def download(source):
    url, expected = source
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read(8 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"Unexpected SHA-256 for {url}")
    return io.BytesIO(data)


def extract(source, directory):
    with tarfile.open(fileobj=download(source), mode="r:gz") as archive:
        archive.extractall(directory, filter="data")


def stage_wintun(directory):
    # Keep the signed upstream binary byte-for-byte intact. The Windows CLI
    # also checks the DLL digest before each privileged launch.
    with zipfile.ZipFile(download(WINTUN)) as archive:
        (directory / "wintun.dll").write_bytes(archive.read("wintun/bin/amd64/wintun.dll"))
        (directory / "Wintun-LICENSE.txt").write_bytes(archive.read("wintun/LICENSE.txt"))


def export_recipes(directory):
    # Export explicit versions from the two source archives. This works in
    # PowerShell and avoids relying on executable shell scripts on Windows.
    extract(COMMON, directory)
    extract(DNS, directory)
    common = directory / "NativeLibsCommon-8.2.1"
    dns = directory / "DnsLibs-2.11.0-alpha.2"

    def export(path, *args):
        subprocess.run(["conan", "export", str(path), "--user", "adguard", "--channel", "oss", *args],
                       check=True)

    export(common, "--version", "8.2.1")
    export(dns, "--version", "2.11.0-alpha.2")
    for recipe in sorted((common / "conan/recipes").glob("*/conanfile.py")):
        export(recipe.parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="New build directory")
    parser.add_argument("--export-recipes", action="store_true", help="Bootstrap a Conan 2 cache")
    parser.add_argument("--wintun-amd64", action="store_true", help="Stage the Windows x64 driver and license")
    args = parser.parse_args()
    args.destination.mkdir(parents=True, exist_ok=False)
    if args.wintun_amd64:
        stage_wintun(args.destination)
    extract(CLIENT, args.destination)
    root = args.destination / "TrustTunnelClient-1.3.0"

    # Preinstall the matching Conan provider so CMake never fetches 'latest'.
    extract(PROVIDER, root / "conan")
    (root / "conan/conan_provider.cmake").rename(root / "cmake/conan_provider.cmake")
    for header in ("dexgram_stdin.h", "dexgram_tun.h"):
        shutil.copyfile(EXTENSION / header, root / "trusttunnel/src" / header)
    subprocess.run(
        ["patch", "-p1", "-t", "-F0", "-N"],
        input=(EXTENSION / "dexgram-stdin.patch").read_text(encoding="utf-8").encode(),
        cwd=root,
        check=True,
    )
    if args.export_recipes:
        export_recipes(args.destination)
    print(root)


if __name__ == "__main__":
    main()
