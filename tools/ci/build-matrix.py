#!/usr/bin/env python3
"""Generate CI packages from the supported combinations declared in config/.

Config files remain the only target list. A config must explicitly name its
OpenWrt releases and SDK mapping; missing or malformed metadata is an error,
never a reason to omit a target from an otherwise successful matrix.
"""

import argparse
import json
from pathlib import Path
import re
import shlex
import sys


ROOT = Path(__file__).resolve().parents[2]
OPENWRT_FIELDS = {"OPENWRT_RELEASES", "OPENWRT_TARGET", "OPENWRT_SUBTARGET"}
# Package-manager policy, not a target list. Patch releases remain pinned in
# each config; a new release line needs an explicit format decision here.
RELEASE_FORMATS = {"24.10": "ipk", "25.12": "apk"}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*")
SDK_NAME = re.compile(r"[a-z0-9][a-z0-9_-]*")


class ConfigError(ValueError):
    pass


def read_config(path):
    """Read literal shell-style assignments without evaluating shell code."""
    values = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            words = shlex.split(line, comments=True)
        except ValueError as error:
            raise ConfigError(f"{path}:{number}: {error}") from error
        if not words:
            continue
        if len(words) != 1 or "=" not in words[0]:
            raise ConfigError(f"{path}:{number}: expected one literal KEY=value assignment")
        key, value = words[0].split("=", 1)
        if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", key):
            raise ConfigError(f"{path}:{number}: invalid key {key!r}")
        if key in values:
            raise ConfigError(f"{path}:{number}: duplicate {key}")
        if key.startswith("OPENWRT_") and key not in OPENWRT_FIELDS:
            raise ConfigError(f"{path}:{number}: unknown OpenWrt field {key}")
        values[key] = value
    return values


def package_extension(release, path):
    if release == "snapshot":
        return "apk"
    match = re.fullmatch(r"([0-9]{2}\.[0-9]{2})\.(0|[1-9][0-9]*)", release)
    if not match or match[1] not in RELEASE_FORMATS:
        raise ConfigError(f"{path}: unsupported OpenWrt release {release!r}; use a pinned supported release")
    return RELEASE_FORMATS[match[1]]


def build_matrix(config_dir=ROOT / "config"):
    paths = sorted(Path(config_dir).glob("*/*.config"))
    if not paths:
        raise ConfigError(f"No build configs found under {config_dir}")
    matrix = []
    for path in paths:
        values = read_config(path)
        platform = path.parent.name
        name = path.stem
        if platform not in {"entware", "openwrt"}:
            raise ConfigError(f"{path}: unsupported platform {platform!r}")
        if not NAME.fullmatch(name):
            raise ConfigError(f"{path}: invalid target name {name!r}")
        if values.get("PLATFORM") != platform or values.get("TARGET") != name:
            raise ConfigError(f"{path}: PLATFORM/TARGET must match its directory and filename")
        try:
            config_name = path.relative_to(ROOT).as_posix()
        except ValueError:
            config_name = path.as_posix()
        item = {
            "config": config_name,
            "platform": platform,
            "name": name,
            "label": name,
            "entware_arch": "",
            "openwrt_target": "",
            "openwrt_subtarget": "",
            "openwrt_version": "",
            "package_ext": "ipk",
        }
        if platform == "entware":
            if OPENWRT_FIELDS.intersection(values):
                raise ConfigError(f"{path}: Entware config must not contain OpenWrt metadata")
            item["entware_arch"] = name.removesuffix("_kn")
            matrix.append(item)
            continue

        missing = sorted(key for key in OPENWRT_FIELDS if not values.get(key))
        if missing:
            raise ConfigError(f"{path}: missing {', '.join(missing)}")
        for key in ("OPENWRT_TARGET", "OPENWRT_SUBTARGET"):
            if not SDK_NAME.fullmatch(values[key]):
                raise ConfigError(f"{path}: invalid SDK mapping {key}={values[key]!r}")
        releases = values["OPENWRT_RELEASES"].split()
        if not releases or len(set(releases)) != len(releases):
            raise ConfigError(f"{path}: OPENWRT_RELEASES must contain distinct supported releases")
        for release in releases:
            matrix.append({
                **item,
                "label": f"{name} / OpenWrt {release}",
                "openwrt_target": values["OPENWRT_TARGET"],
                "openwrt_subtarget": values["OPENWRT_SUBTARGET"],
                "openwrt_version": release,
                "package_ext": package_extension(release, path),
            })

    # The measured snapshot SDKs are expensive; let them overlap other builds.
    # Every declared pair still runs exactly once, regardless of its priority.
    matrix.sort(key=lambda item: item["openwrt_version"] != "snapshot")
    return matrix


def matrix_summary(matrix):
    lines = [
        "## Supported package builds",
        "",
        f"{len(matrix)} declared combinations; every matrix job must produce a verified package.",
        "The target configs declare supported releases and SDK mappings explicitly.",
        "",
        "| Platform | Package architecture | OpenWrt release | SDK | Format |",
        "|---|---|---|---|---|",
    ]
    for item in matrix:
        sdk = item["entware_arch"] or f'{item["openwrt_target"]}/{item["openwrt_subtarget"]}'
        lines.append(
            f'| {item["platform"]} | `{item["name"]}` | {item["openwrt_version"] or "—"} | '
            f'`{sdk}` | {item["package_ext"]} |'
        )
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", type=Path, default=ROOT / "config")
    parser.add_argument("--github-output", type=Path, help="append the configs output for GitHub Actions")
    parser.add_argument("--summary", type=Path, help="append the supported-combinations table")
    args = parser.parse_args()
    try:
        matrix = build_matrix(args.config_dir)
        if args.github_output:
            with args.github_output.open("a", encoding="utf-8") as output:
                output.write(f"configs={json.dumps(matrix, separators=(',', ':'))}\n")
        else:
            print(json.dumps(matrix, indent=2))
        if args.summary:
            with args.summary.open("a", encoding="utf-8") as summary:
                summary.write(matrix_summary(matrix))
    except (ConfigError, OSError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
