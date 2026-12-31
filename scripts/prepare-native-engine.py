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


def extract(source, directory):
    url, expected = source
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read(8 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"Unexpected SHA-256 for {url}")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        archive.extractall(directory, filter="data")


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
    args = parser.parse_args()
    args.destination.mkdir(parents=True, exist_ok=False)
    extract(CLIENT, args.destination)
    root = args.destination / "TrustTunnelClient-1.3.0"

    # Preinstall the matching Conan provider so CMake never fetches 'latest'.
    extract(PROVIDER, root / "conan")
    (root / "conan/conan_provider.cmake").rename(root / "cmake/conan_provider.cmake")
    shutil.copyfile(EXTENSION / "dexgram_stdin.h", root / "trusttunnel/src/dexgram_stdin.h")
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
