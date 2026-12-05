#!/usr/bin/env python3
"""Keep required SDK feeds, including modern `--root` feed options."""
from pathlib import Path
import shlex
import sys

REQUIRED = {"base", "packages", "luci"}


def select_feeds(source: str) -> str:
    selected = {}
    for line in source.splitlines():
        fields = shlex.split(line, comments=True)
        if not fields or fields[0] not in {"src-git", "src-git-full"}:
            continue
        index = 1
        while index < len(fields) and fields[index].startswith("--"):
            index += 1
        if index + 1 >= len(fields) or fields[index] not in REQUIRED:
            continue
        name, url = fields[index:index + 2]
        if name in selected:
            raise ValueError(f"Duplicate required feed: {name}")
        # Branches/tags support shallow clones. Preserve full clones when an
        # SDK pins a commit: shallow servers need not allow arbitrary SHA fetches.
        if "^" not in url:
            fields[0] = "src-git"
        selected[name] = " ".join(fields)
    missing = REQUIRED - selected.keys()
    if missing:
        raise ValueError("SDK is missing required feeds: " + ", ".join(sorted(missing)))
    return "\n".join(selected[name] for name in ("base", "packages", "luci")) + "\n"


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} INPUT OUTPUT")
    try:
        selected = select_feeds(Path(sys.argv[1]).read_text())
    except ValueError as error:
        raise SystemExit(str(error)) from error
    Path(sys.argv[2]).write_text(selected)


if __name__ == "__main__":
    main()
