#!/usr/bin/env python3
"""Measure one CI command; keep its exit status, output and machine context.

Example (run each baseline/candidate on the same otherwise idle machine):
  python3 tools/bench/ci-measure.py --label e2e --cpus 4 \
    --cwd src/frontend --output /tmp/e2e.json -- bun run test:e2e:mtc
"""

import argparse
import datetime
import json
import os
from pathlib import Path
import platform
import resource
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True)
    parser.add_argument("--cwd", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cpus", type=int, default=0,
                        help="Pin the command and its children to this many available CPUs")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("a command is required after --")
    available = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else []
    selected = available[:args.cpus] if args.cpus else available
    if args.cpus < 0 or args.cpus > len(available):
        parser.error("--cpus must fit the available CPU affinity")
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    log_path = output.with_suffix(".log")
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=args.cwd, text=True
    ).strip()
    dirty = bool(subprocess.check_output(
        ["git", "status", "--porcelain"], cwd=args.cwd, text=True
    ).strip())
    start_time = datetime.datetime.now(datetime.timezone.utc).isoformat()
    start = time.perf_counter()
    with log_path.open("w") as log:
        process = subprocess.Popen(
            command, cwd=args.cwd, stdout=log, stderr=subprocess.STDOUT,
            preexec_fn=(lambda: os.sched_setaffinity(0, selected)) if selected else None,
        )
        exit_code = process.wait()
    elapsed = time.perf_counter() - start
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    result = {
        "label": args.label,
        "command": command,
        "cwd": str(args.cwd.resolve()),
        "commit": commit,
        "dirty_worktree": dirty,
        "started_at": start_time,
        "wall_seconds": round(elapsed, 3),
        "user_seconds": round(usage.ru_utime, 3),
        "system_seconds": round(usage.ru_stime, 3),
        "largest_child_max_rss_kib": usage.ru_maxrss,
        "exit_code": exit_code,
        "cpu_affinity": selected,
        "platform": platform.platform(),
        "log": str(log_path),
    }
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2), flush=True)
    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
