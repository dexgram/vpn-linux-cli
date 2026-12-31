#!/usr/bin/env python3
"""Record the files in a DexGram native test bundle after final assembly."""

import argparse
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("platform", choices=("windows", "macos"))
    args = parser.parse_args()
    files = {}
    for path in sorted(args.directory.iterdir()):
        if path.is_symlink() or not path.is_file():
            parser.error(f"unexpected bundle entry: {path.name}")
        with path.open("rb") as source:
            files[path.name] = hashlib.file_digest(source, "sha256").hexdigest()
    manifest = {"version": 1, "platform": args.platform, "files": files}
    with (args.directory / "dexgram-bundle.json").open("x", encoding="utf-8") as output:
        json.dump(manifest, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
