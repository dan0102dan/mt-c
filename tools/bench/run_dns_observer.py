#!/usr/bin/env python3
"""Exercise the real packet observer in a disposable network namespace.

Build src/backend-c/build/host/dns-observer-peer, then run:
  unshare -Urn python3 tools/bench/run_dns_observer.py --check
  unshare -Urn python3 tools/bench/run_dns_observer.py --benchmark --output DIR

The paired benchmark uses the same production proxy and DEBUG formatting in
both variants, with output directed to /dev/null. Only observation changes.
These are host Linux measurements, not Keenetic/OpenWrt hardware estimates.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import select
import selectors
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PEER = ROOT / "src/backend-c/build/host/dns-observer-peer"


def require_namespace():
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("refusing to change the host network; run with unshare -Urn")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)


def query_wire(sequence, domain="observer.test"):
    name = b"".join(bytes([len(label)]) + label.encode("ascii") for label in domain.split(".")) + b"\0"
    return struct.pack("!HHHHHH", sequence & 0xffff, 0x0100, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)


class Stub:
    """Local synthetic DNS responder; no upstream/network access."""
    def __init__(self, port=53, ipv6=True):
        self.selector = selectors.DefaultSelector()
        self.stopping = threading.Event()
        self.sockets = []
        try:
            for family in ([socket.AF_INET, socket.AF_INET6] if ipv6 else [socket.AF_INET]):
                sock = socket.socket(family, socket.SOCK_DGRAM)
                self.sockets.append(sock)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", port))
                sock.setblocking(False)
                self.selector.register(sock, selectors.EVENT_READ)
        except BaseException:
            self.close()
            raise
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stopping.is_set():
            for key, _ in self.selector.select(0.05):
                for _ in range(128):
                    try:
                        data, address = key.fileobj.recvfrom(2048)
                    except BlockingIOError:
                        break
                    if len(data) < 12 or data[2] & 0x80:
                        continue
                    reply = bytearray(data)
                    reply[2:4] = b"\x81\x80"
                    reply[6:12] = bytes(6)
                    try:
                        key.fileobj.sendto(reply, address)
                    except BlockingIOError:
                        pass

    def close(self):
        self.stopping.set()
        if hasattr(self, "thread"):
            self.thread.join(timeout=2)
        self.selector.close()
        for sock in self.sockets:
            sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Peer:
    def __init__(self, binary, directory, name, args=(), argv0=None):
        self.log_path = Path(directory) / f"{name}.log"
        self.log = self.log_path.open("w")
        self.closed = False
        try:
            self.process = subprocess.Popen([argv0 or str(binary), *args], executable=str(binary),
                                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=self.log, text=True, bufsize=1)
        except BaseException:
            self.log.close()
            raise
        try:
            if self.readline() != "ready":
                raise RuntimeError("peer did not acknowledge startup")
        except BaseException:
            self.close(suppress_errors=True)
            raise

    def readline(self, timeout=5):
        readable, _, _ = select.select([self.process.stdout], [], [], timeout)
        if not readable:
            raise RuntimeError(f"peer timed out; stderr: {self.logs()[-3000:]}")
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError(f"peer exited ({self.process.poll()}); stderr: {self.logs()[-3000:]}")
        return line.strip()

    def command(self, command):
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()
        return self.readline()

    def stats(self):
        return json.loads(self.command("stats"))

    def action(self, command):
        acknowledgement = self.command(command)
        if acknowledgement != command + " ok":
            raise RuntimeError(f"unexpected acknowledgement: {acknowledgement}")

    def logs(self):
        self.log.flush()
        return self.log_path.read_text()

    def close(self, suppress_errors=False):
        if self.closed:
            return
        self.closed = True
        failure = None
        try:
            if self.process.poll() is None:
                try:
                    self.action("quit")
                    self.process.wait(timeout=3)
                except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                    failure = RuntimeError(f"peer shutdown failed: {error}")
                    if self.process.poll() is None:
                        try:
                            self.process.kill()
                        except ProcessLookupError:
                            pass
                    self.process.wait(timeout=3)
            if failure is None and self.process.returncode != 0:
                failure = RuntimeError(f"peer exited ({self.process.returncode}) during shutdown; "
                                       f"stderr: {self.logs()[-3000:]}")
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            failure = RuntimeError(f"peer cleanup failed: {error}")
        finally:
            for stream in (self.process.stdin, self.process.stdout, self.log):
                try:
                    stream.close()
                except OSError as error:
                    if failure is None:
                        failure = RuntimeError(f"peer stream cleanup failed: {error}")
        if failure is not None and not suppress_errors:
            raise failure

    def __enter__(self):
        return self

    def __exit__(self, exception_type, _exception, _traceback):
        self.close(suppress_errors=exception_type is not None)


def one_query(port=53, ipv6=False, sequence=1, domain="observer.test"):
    with socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        wire = query_wire(sequence, domain)
        sock.sendto(wire, ("::1" if ipv6 else "127.0.0.1", port))
        answer, _ = sock.recvfrom(2048)
        if len(answer) < 12 or answer[:2] != wire[:2] or not answer[2] & 0x80:
            raise AssertionError("invalid synthetic DNS reply")


def wait_stats(peer, predicate, timeout=2):
    deadline = time.monotonic() + timeout
    while True:
        stats = peer.stats()
        if predicate(stats):
            return stats
        if time.monotonic() >= deadline:
            raise AssertionError(f"observer state did not converge: {stats}")
        time.sleep(0.01)


def percentile(values, quantile):
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * quantile
    low = int(position)
    return ordered[low] + (ordered[min(low + 1, len(ordered) - 1)] - ordered[low]) * (position - low)


def load(port, qps, duration):
    """Scheduled UDP load; pending IDs bound naturally by requested workload."""
    expected = max(1, int(qps * duration))
    if expected >= 65536 or qps <= 0:
        raise ValueError("one run must contain 1..65535 uniquely identified queries")
    pending, latencies = {}, []
    sent = received = invalid = send_errors = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("127.0.0.1", port))
        sock.setblocking(False)
        started = time.monotonic()
        stop = started + duration
        deadline = stop + 1.5
        while True:
            now = time.monotonic()
            if now >= deadline or (sent == expected and not pending and now >= stop):
                break
            batch = 0
            while sent < expected and now >= started + sent / qps and batch < 128:
                identifier = sent
                requested_at = time.monotonic_ns()
                try:
                    sock.send(query_wire(identifier))
                    pending[identifier] = requested_at
                except (BlockingIOError, OSError):
                    send_errors += 1
                sent += 1
                batch += 1
            next_send = started + sent / qps if sent < expected else deadline
            wake_at = min(next_send, stop) if sent == expected and not pending else next_send
            wait = max(0, min(0.02, wake_at - time.monotonic(), deadline - time.monotonic()))
            readable, _, _ = select.select([sock], [], [], wait)
            if not readable:
                continue
            for _ in range(256):
                try:
                    answer = sock.recv(2048)
                except BlockingIOError:
                    break
                received_at = time.monotonic_ns()
                if len(answer) < 12 or not answer[2] & 0x80:
                    invalid += 1
                    continue
                identifier = struct.unpack_from("!H", answer)[0]
                requested_at = pending.pop(identifier, None)
                if requested_at is None:
                    invalid += 1
                    continue
                received += 1
                latencies.append((received_at - requested_at) / 1000)
        elapsed = time.monotonic() - started
    return dict(sent=sent, received=received, failed=sent - received,
                invalid=invalid, send_errors=send_errors, elapsed_seconds=elapsed,
                achieved_qps=received / elapsed, p50_us=percentile(latencies, 0.5),
                p95_us=percentile(latencies, 0.95), p99_us=percentile(latencies, 0.99))


def check_observation_log(line, upstream_peer, resolver_hint=None, encryption=None):
    """Validate raw producer metadata, including omission of unavailable hints."""
    assert "dns upstream observed: " in line, line
    assert f" upstream_peer={upstream_peer} " in line, line
    assert " observed_elapsed_us=" in line, line
    assert line.endswith(" attempts=1 rcode=0 truncated=false"), line
    assert " selected=" not in line, line
    for key, value in (("resolver_hint", resolver_hint), ("encryption", encryption)):
        if value is None:
            assert f" {key}=" not in line, line
        else:
            assert f" {key}={value} " in line, line


def check(binary, directory):
    with Stub(), Stub(54321, ipv6=False):
        with Peer(binary, directory, "smoke", ["--observe"]) as peer:
            initial = peer.stats()
            assert initial["active"] and initial["allocated_bytes"] > 0, initial
            assert initial["actual_socket_bytes"] > 0, initial
            for ipv6 in (False, True):
                for sequence in range(4):
                    one_query(ipv6=ipv6, sequence=sequence)
            dual_stack = wait_stats(peer, lambda state: state["replies"] >= 8)
            assert dual_stack["replies"] == 8 and dual_stack["packets"] == 16, dual_stack
            assert dual_stack["kernel_drops"] == 0, dual_stack
            unmapped = [line for line in peer.logs().splitlines()
                        if "dns upstream observed: domain=observer.test " in line]
            assert len(unmapped) == 8, unmapped
            for upstream_peer in ("127.0.0.1:53", "[::1]:53"):
                matching = [line for line in unmapped if f" upstream_peer={upstream_peer} " in line]
                assert len(matching) == 4, matching
                for line in matching:
                    check_observation_log(line, upstream_peer)
            for sequence in range(4):
                one_query(54321, sequence=sequence)
            time.sleep(0.05)
            assert peer.stats()["packets"] == dual_stack["packets"], "unrelated UDP passed the kernel filter"
            peer.action("disable")
            disabled = peer.stats()
            for key in ("active", "paused", "allocated_bytes", "actual_socket_bytes", "packets", "replies"):
                assert not disabled[key], disabled
            one_query(sequence=10)
            peer.action("enable")
            restarted = peer.stats()
            assert restarted["packets"] == 0 and restarted["replies"] == 0, restarted
            assert restarted["allocated_bytes"] == initial["allocated_bytes"], restarted
            one_query(sequence=11)
            wait_stats(peer, lambda state: state["replies"] == 1)
            peer.action("disable")
            with Peer(binary, directory, "fake-doh", ["-p", "40510", "-r",
                      "https://dns.test/dns-query?token=secret"], argv0="https-dns-proxy"):
                peer.action("enable")
                one_query(40510, domain="mapped.observer.test")
                mapped = wait_stats(peer, lambda state: state["replies"] == 1)
                logs = peer.logs()
                matching = [line for line in logs.splitlines() if "domain=mapped.observer.test " in line]
                assert matching, matching
                check_observation_log(matching[-1], "127.0.0.1:40510",
                                      resolver_hint="https://dns.test/dns-query", encryption="doh")
                assert "token=secret" not in logs, "provider URL leaked its query string"
            with Stub(40510, ipv6=False):
                one_query(40510, domain="stale.observer.test")
                stale = wait_stats(peer, lambda state: state["replies"] == 2)
                matching = [line for line in peer.logs().splitlines() if "domain=stale.observer.test " in line]
                assert matching, matching
                check_observation_log(matching[-1], "127.0.0.1:40510")
        with Peer(binary, directory, "smoke-flood", ["--observe", "--quiet", "--forward", "13553", "53"]) as peer:
            before = peer.stats()
            pressure = load(13553, 3000, 1.2)
            after = peer.stats()
            assert after["pauses"] > 0, after
            assert after["allocated_bytes"] == before["allocated_bytes"], after
            assert pressure["received"] > 0 and pressure["invalid"] == 0, pressure
            for sequence in range(10):
                one_query(13553, sequence=50000 + sequence, domain="after-pressure.observer.test")
            final = peer.stats()
            assert final["forwarded"] >= after["forwarded"] + 10, final
    result = dict(scope="host Linux packet socket in a disposable namespace; synthetic DNS replies",
                  dual_stack=dual_stack, disabled=disabled, mapping=mapped, stale_pid=stale,
                  pressure=pressure, flood=final)
    print("kernel observer checks passed", flush=True)
    return result


def memory_snapshot(pid):
    result = {}
    for filename, wanted in (("status", {"VmRSS", "VmHWM"}),
                             ("smaps_rollup", {"Rss", "Pss", "Private_Clean", "Private_Dirty"})):
        try:
            contents = Path(f"/proc/{pid}/{filename}").read_text()
        except (OSError, PermissionError):
            result[filename + "_available"] = False
            continue
        for line in contents.splitlines():
            key, _, value = line.partition(":")
            if key in wanted:
                result[key + "_kib"] = int(value.split()[0])
    return result


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def benchmark(args, directory):
    sources = [Path(__file__), ROOT / "tools/bench/dns-observer-host.c"]
    sources += [ROOT / "src/backend-c" / path for path in (
        "src/platform/dns_observer.c", "src/platform/dns_resolvers.c", "src/dns/observe.c", "src/dns/proxy.c",
        "include/magitrickle/dns_observer.h", "include/magitrickle/dns_resolvers.h", "include/magitrickle/dns_observe.h")]
    metadata = dict(scope="host production proxy plus optional loopback AF_PACKET observer; no routing/firewall writes",
                    caveats=["synthetic local replies, no TLS/provider benchmark", "not router hardware or firmware",
                             "high-rate observations intentionally pause at the production budget",
                             "CPU is the proxy process only; filter/softirq work charged elsewhere is not measured",
                             "sender and synthetic upstream process CPU are outside the process measurement"],
                    binary=str(args.peer), binary_sha256=digest(args.peer),
                    source_sha256={str(path.relative_to(ROOT)): digest(path) for path in sources},
                    git_commit=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                    host=list(platform.uname()), python=sys.version, started_unix=time.time(),
                    parameters=dict(repeats=args.repeats, duration=args.duration, idle_seconds=args.idle_seconds,
                                    warmup_seconds=args.warmup, normal_qps=args.normal_qps, high_qps=args.high_qps),
                    mapped_doh="synthetic https-dns-proxy process at 127.0.0.1:40510; includes bounded /proc validation and label formatting",
                    logging="both variants format proxy DEBUG logs to /dev/null; enabled also formats bounded observer logs")
    (directory / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    rows = []
    cases = (("idle", 0), ("normal", args.normal_qps),
             ("mapped_doh", args.normal_qps), ("high", args.high_qps))
    with Stub(), Peer(args.peer, directory, "benchmark-doh-stub",
                      ["-p", "40510", "-r", "https://dns.test/dns-query?token=secret"],
                      argv0="https-dns-proxy"), (directory / "results.jsonl").open("x") as output:
        for case, qps in cases:
            for repeat in range(args.repeats):
                variants = (False, True) if repeat % 2 == 0 else (True, False)
                for enabled in variants:
                    variant = "enabled" if enabled else "disabled"
                    upstream_port = 40510 if case == "mapped_doh" else 53
                    command = ["--quiet", "--forward", "13553", str(upstream_port)]
                    if enabled:
                        command.append("--observe")
                    with Peer(args.peer, directory, f"{case}-{repeat}-{variant}", command) as peer:
                        if qps and args.warmup:
                            load(13553, min(qps, 100), args.warmup)
                        before = peer.stats()
                        memory_before = memory_snapshot(peer.process.pid)
                        started = time.monotonic()
                        if qps:
                            workload = load(13553, qps, args.duration)
                        else:
                            time.sleep(args.idle_seconds)
                            workload = dict(sent=0, received=0, failed=0, invalid=0, send_errors=0,
                                            elapsed_seconds=time.monotonic() - started,
                                            achieved_qps=0, p50_us=None, p95_us=None, p99_us=None)
                        after = peer.stats()
                        if case == "mapped_doh" and enabled:
                            if after["replies"] <= before["replies"] or after["logs"] <= before["logs"]:
                                raise AssertionError(f"mapped DoH benchmark observed no responses: {before} -> {after}")
                        elapsed = time.monotonic() - started
                        memory_after = memory_snapshot(peer.process.pid)
                        cpu = after["cpu_seconds"] - before["cpu_seconds"]
                        row = dict(case=case, variant=variant, repeat=repeat, target_qps=qps,
                                   upstream_port=upstream_port,
                                   wall_seconds=elapsed, cpu_seconds=cpu, cpu_percent_one_core=100 * cpu / elapsed,
                                   cpu_us_per_reply=cpu * 1e6 / workload["received"] if workload["received"] else None,
                                   workload=workload, before=before, after=after,
                                   memory_before=memory_before, memory_after=memory_after)
                        rows.append(row)
                        output.write(json.dumps(row) + "\n"); output.flush()
                        print(f"{case} {repeat + 1}/{args.repeats} {variant}: "
                              f"CPU {row['cpu_percent_one_core']:.3f}% RSS {memory_after.get('VmRSS_kib')} KiB "
                              f"replies {workload['received']}/{workload['sent']}", flush=True)
    summary = []
    for case, _ in cases:
        for variant in ("disabled", "enabled"):
            selected = [row for row in rows if row["case"] == case and row["variant"] == variant]
            def median_values(function):
                values = [function(row) for row in selected]
                values = [value for value in values if value is not None]
                return statistics.median(values) if values else None
            summary.append(dict(case=case, variant=variant, runs=len(selected),
                                wall_seconds_total=sum(row["wall_seconds"] for row in selected),
                                cpu_seconds_total=sum(row["cpu_seconds"] for row in selected),
                                cpu_percent_one_core_median=median_values(lambda row: row["cpu_percent_one_core"]),
                                cpu_us_per_reply_median=median_values(lambda row: row["cpu_us_per_reply"]),
                                rss_kib_median=median_values(lambda row: row["memory_after"].get("VmRSS_kib")),
                                p50_us_median=median_values(lambda row: row["workload"]["p50_us"]),
                                p95_us_median=median_values(lambda row: row["workload"]["p95_us"]),
                                sent=sum(row["workload"]["sent"] for row in selected),
                                received=sum(row["workload"]["received"] for row in selected),
                                failed=sum(row["workload"]["failed"] for row in selected),
                                observation_pauses=sum(row["after"]["pauses"] - row["before"]["pauses"] for row in selected),
                                observer_allocated_bytes=max(row["after"]["allocated_bytes"] for row in selected),
                                requested_socket_bytes=max(row["after"]["requested_socket_bytes"] for row in selected),
                                actual_socket_bytes_max=max(row[stage]["actual_socket_bytes"]
                                                            for row in selected for stage in ("before", "after"))))
    (directory / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--peer", type=Path, default=DEFAULT_PEER)
    parser.add_argument("--check", action="store_true", help="run kernel smoke checks (default without --benchmark)")
    parser.add_argument("--benchmark", action="store_true", help="run paired CPU/memory/latency measurements")
    parser.add_argument("--output", type=Path, help="new output directory, required for benchmark")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--duration", type=float, default=3)
    parser.add_argument("--idle-seconds", type=float, default=2)
    parser.add_argument("--warmup", type=float, default=0.5)
    parser.add_argument("--normal-qps", type=float, default=100)
    parser.add_argument("--high-qps", type=float, default=3000)
    args = parser.parse_args()
    args.peer = args.peer.resolve()
    if not args.peer.is_file():
        parser.error(f"build the peer first: {args.peer}")
    if args.benchmark and not args.output:
        parser.error("--benchmark requires --output")
    numbers = (args.repeats, args.duration, args.idle_seconds, args.normal_qps, args.high_qps)
    if any(not math.isfinite(number) or number <= 0 for number in numbers) or not math.isfinite(args.warmup) or args.warmup < 0:
        parser.error("measurement parameters must be positive; warmup may be zero")
    if max(args.normal_qps, args.high_qps) * args.duration >= 65536:
        parser.error("a measured run must use fewer than 65536 DNS IDs")
    require_namespace()
    if args.benchmark:
        directory = args.output.resolve()
        directory.mkdir(parents=True, exist_ok=False)
        if args.check:
            result = check(args.peer, directory)
            (directory / "checks.json").write_text(json.dumps(result, indent=2) + "\n")
        benchmark(args, directory)
    else:
        with tempfile.TemporaryDirectory(prefix="mt-dns-observer-") as directory:
            print(json.dumps(check(args.peer, directory), indent=2))


if __name__ == "__main__":
    main()
