#!/usr/bin/env python3
"""Verify the architecture recorded in an SDK-built OpenWrt APK."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


class PackageError(RuntimeError):
    pass


def check_package(package, apk_tool, expected_architecture):
    # The same SDK host command is used by build-upgrade-fixture.py and the
    # real emulator upgrade gate. Let apk decode ADB rather than parsing its
    # binary representation or trusting the package's filename.
    result = subprocess.run(
        [str(apk_tool), "adbdump", "--format", "json", str(package)],
        check=True, capture_output=True, text=True,
    )
    metadata = json.loads(result.stdout)
    info = metadata.get("info") if isinstance(metadata, dict) else None
    if not isinstance(info, dict) or info.get("name") != "mt-c":
        raise PackageError("expected an mt-c APK with package info metadata")
    if not expected_architecture or info.get("arch") != expected_architecture:
        raise PackageError(f"APK architecture is {info.get('arch')!r}, expected {expected_architecture!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--apk-tool", type=Path, required=True)
    parser.add_argument("--expected-architecture", required=True)
    args = parser.parse_args()
    try:
        check_package(args.package, args.apk_tool, args.expected_architecture)
        print(f"PASS: {args.package} declares architecture {args.expected_architecture}")
    except (PackageError, OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
