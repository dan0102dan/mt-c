#!/usr/bin/env python3
"""Compare the working tree to a Git revision on one Linux CPU, without kernel writes."""
import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND = Path("src/backend-c")
HARNESS = ROOT / "tools/bench/routing.c"
SOURCES = [
    "src/platform/loop.c", "src/util/queue.c",
    "src/dns/pipeline.c", "src/dns/wire.c", "src/dns_cache/cache.c",
    "src/rules/match.c", "src/rules/wildcard.c", "src/rules/snapshot.c",
    "src/subscriptions/subparse.c", "src/subscriptions/runtime.c", "src/netfilter/ipset.c",
    "src/logging/log.c", "src/config/id.c", "src/config/models.c", "src/api/json.c",
    "src/util/lookup.c", "src/util/err.c", "src/util/rand.c", "tests/unit/fake_ipset_nl.c",
]
FLAGS = [
    "-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
    "-D_POSIX_C_SOURCE=200809L", "-ffunction-sections", "-fdata-sections",
    "-Iinclude", "-Isrc", "-Itests/unit", "-Wl,--gc-sections",
]
CASES = {
    "watch1": 85_000, "watch10": 85_000, "watch100": 85_000,
    "wire": 1_000_000, "name": 2_000_000, "escaped": 15_000,
    "a": 1_500_000, "miss": 1_500_000, "multi": 300_000,
    "multiglob": 4000, "multiregex": 700, "chain": 100_000, "rotate": 32_768, "fanin": 1200,
    "cache": 5, "aliases": 4, "snapshot": 15, "json": 4,
    "regex": 1500, "wildcard": 5000, "manual": 5000, "keyword": 5000,
    "sync": 6, "exact": 10, "static": 25,
}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def build(tree, binary):
    """Use each tree's own sources, even for files that share an interface."""
    sources = list(SOURCES)
    flags = FLAGS.copy()
    inputs = ["src/netfilter/ruleset.c", "tests/unit/fake_ipset_nl.h"]
    if (tree / "src/api/rules_json.c").exists():
        sources.append("src/api/rules_json.c")
    else:
        flags.append("-DLEGACY_RULES_JSON")
        inputs.append("src/api/subscriptions_api.c")
    inputs.extend(sources)
    inputs.extend(str(file.relative_to(tree)) for file in (tree / "include").rglob("*.h"))
    digest = hashlib.sha256()
    for path in sorted(inputs):
        digest.update(path.encode() + b"\0" + hashlib.sha256((tree / path).read_bytes()).digest())
    base = ["gcc", *flags, str(HARNESS), *sources, "-lpcre2-8", "-lcjson", "-lpthread"]
    subprocess.run([*base, "-o", binary], check=True, cwd=tree)
    wrap = ["-Wl,--wrap=" + f for f in ("malloc", "calloc", "realloc", "strdup")]
    subprocess.run([*base, "-DCOUNT_ALLOCATIONS", *wrap, "-o", str(binary) + "-count"],
                   check=True, cwd=tree)
    return digest.hexdigest()


def sample(binary, case, iterations):
    return json.loads(subprocess.check_output([binary, case, str(iterations)]))


def run(args, directory):
    revision = git("rev-parse", "--verify", args.baseline + "^{commit}").decode().strip()
    archive = git("archive", revision, str(BACKEND))
    subprocess.run(["tar", "-xf", "-", "-C", directory], input=archive, check=True)
    trees = {"baseline": directory / BACKEND, "candidate": ROOT / BACKEND}
    hashes = {key: build(tree, directory / key) for key, tree in trees.items()}
    os.sched_setaffinity(0, {args.cpu})
    report = {
        "utc": datetime.now(timezone.utc).isoformat(), "baseline": revision,
        "os": platform.system(), "arch": platform.machine(), "kernel": platform.release(),
        "cpu": args.cpu, "pairs": args.pairs, "libc": platform.libc_ver(),
        "compiler": subprocess.check_output(["gcc", "--version"], text=True).splitlines()[0],
        "harness_sha256": hashlib.sha256(HARNESS.read_bytes()).hexdigest(),
        "allocation_header_sha256": hashlib.sha256(HARNESS.with_name("bench_allocations.h").read_bytes()).hexdigest(),
        "backend_inputs_sha256": hashes,
        "scope": "Linux host, process CPU, VmHWM including setup, fake netfilter transport",
        "cases": {},
    }
    for case, iterations in CASES.items():
        iterations = 2 if args.smoke else iterations
        samples = {key: {"cpu_ns": [], "peak_kib": []} for key in trees}
        report["cases"][case] = dict(iterations=iterations, samples=samples)
        for key, row in samples.items():
            # The JSON tree is allocated inside the cJSON shared library.
            if case != "json":
                counted = sample(directory / (key + "-count"), case, 1)
                row["backend_allocations_per_op"] = counted["allocations"]
                row["backend_requested_bytes_per_op"] = counted["requested_bytes"]
        for pair in range(args.pairs):
            for key in (list(trees) if pair % 2 == 0 else reversed(trees)):
                run = sample(directory / key, case, iterations)
                for metric in ("cpu_ns", "peak_kib"):
                    samples[key][metric].append(run[metric])
        print(f"{case:10}", end="")
        for key, row in samples.items():
            cpu = statistics.median(row["cpu_ns"]) / iterations
            peak = statistics.median(row["peak_kib"])
            print(f" {key} {cpu:12.1f} ns/op {peak:6.0f} KiB", end="")
        print(flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default="3d7a099bed77ac9f614198cfc6d750d86b6b859c")
    parser.add_argument("--cpu", type=int, default=min(os.sched_getaffinity(0)))
    parser.add_argument("--pairs", type=int, default=7)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--smoke", action="store_true", help="validate fixtures, omit timing report")
    args = parser.parse_args()
    if args.smoke:
        args.pairs = 1
    elif not args.output or args.output.exists() or args.pairs < 1:
        parser.error("provide a new --output file and a positive --pairs count")
    if args.cpu not in os.sched_getaffinity(0):
        parser.error("pick an available CPU")
    with tempfile.TemporaryDirectory(prefix="mt-routing-") as temp:
        report = run(args, Path(temp))
    if not args.smoke:
        with args.output.open("x") as output:
            json.dump(report, output, indent=2)
            output.write("\n")


if __name__ == "__main__":
    main()
