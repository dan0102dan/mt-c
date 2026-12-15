"""Paired DNS tests with a delayed local upstream in a disposable Linux VM."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

UPSTREAM = "192.0.2.2:25399"
PROXY = "127.0.0.1:23553"
ISOLATED = ["unshare", "--net", sys.executable, __file__]
BUILDS = ("baseline", "candidate")


def check_guest():
    if not __debug__ or "mt_delay=1" not in Path("/proc/cmdline").read_text().split():
        sys.exit("Use a disposable VM with mt_delay=1 on the kernel command line.")
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        sys.exit("Start the test in a new guest network namespace.")
    os.environ["GOMAXPROCS"] = "1"


def command(*args):
    return subprocess.check_output(args, text=True, timeout=12)


def link(name, address):
    command("ip", "link", "set", "lo", "up")
    command("ip", "addr", "add", address, "dev", name)
    command("ip", "link", "set", name, "up")
    command("tc", "qdisc", "add", "dev", name, "root", "netem", "delay", "2500us")


def queues(name):
    stats = command("tc", "-s", "qdisc", "show", "dev", name)
    counts = re.search(r"Sent (\d+) bytes (\d+) pkt \(dropped (\d+),", stats)
    assert counts and "qdisc netem" in stats and "delay " in stats, stats
    size, packets, drops = map(int, counts.groups())
    assert drops == 0
    return dict(bytes=size, packets=packets, drops=drops, config=stats.splitlines()[0].strip())


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=8)


def serve():
    os.sched_setaffinity(0, {1})
    print("ready", flush=True)
    assert input() == "start"
    link("resolver", "192.0.2.2/30")
    stub = subprocess.Popen(["./dnsstub", "-listen", UPSTREAM, "-cname", "2",
                             "-answer-count", "4", "-compress"], stdout=subprocess.DEVNULL)
    try:
        print("started", flush=True)
        assert input() == "finish" and stub.poll() is None
        print(json.dumps(queues("resolver")), flush=True)
    finally:
        stop(stub)


def probe(addr, proto):
    command("./dnsload", "-mode", "probe", "-proto", proto, "-server", addr, "-probe-limit", "8s")


def load(proto, seconds):
    out = subprocess.check_output(["./dnsload", "-server", PROXY, "-proto", proto,
                                   "-concurrency", "10", "-qps", "500", "-ndomains", "1024",
                                   "-duration", str(seconds) + "s"], timeout=seconds + 10)
    row = json.loads(out)
    assert row["sent"] == row["ok"] > 0 and row["errors"] == row["timeouts"] == row["invalid"] == 0
    return row


def members():
    result = {}
    for line in command("ipset", "save").splitlines():
        fields = line.split()
        if len(fields) < 2 or not fields[1].startswith("mt_aa000001_"):
            continue
        if fields[0] == "create":
            result[fields[1]] = {}
        elif fields[0] == "add":
            ttl = int(fields[fields.index("timeout") + 1])
            assert abs(ttl - 3900) <= 30
            result[fields[1]][fields[2]] = ttl
    assert set(result["mt_aa000001_4"]) == {f"10.99.0.{i}" for i in range(1, 5)}
    assert result["mt_aa000001_6"] == {}
    return result


def snapshot(pid):
    root = Path("/proc") / str(pid)
    fields = (root / "stat").read_text().split(")", 1)[1].split()
    proc = dict(cpu_ticks=int(fields[11]) + int(fields[12]))
    for file in ("status", "io"):
        for line in (root / file).read_text().splitlines():
            key, _, value = line.partition(":")
            if key in ("VmRSS", "VmHWM", "wchar", "syscw"):
                proc[key] = int(value.split()[0])
    return proc


def run(build, proto, rep, seconds):
    assert build in BUILDS and proto in ("udp", "tcp")
    os.sched_setaffinity(0, {2})
    yaml = Path("config.yaml").read_bytes()
    section = b"upstream:\n      address: 127.0.0.1"
    assert yaml.count(section) == yaml.count(b"logLevel: error") == 1
    yaml = yaml.replace(section, section.replace(b"127.0.0.1", b"192.0.2.2"))
    yaml = yaml.replace(b"logLevel: error", b"logLevel: info")
    with tempfile.TemporaryDirectory() as temp:
        config = Path(temp) / "config.yaml"
        config.write_bytes(yaml)
        peer = subprocess.Popen(ISOLATED + ["serve"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        try:
            assert peer.stdout.readline().strip() == "ready"
            command("ip", "link", "add", "router", "type", "veth", "peer", "name", "resolver")
            command("ip", "link", "set", "resolver", "netns", str(peer.pid))
            link("router", "192.0.2.1/30")
            print("start", file=peer.stdin, flush=True)
            assert peer.stdout.readline().strip() == "started"
            probe(UPSTREAM, proto)
            daemon = subprocess.Popen(["./" + build, "--config", str(config)], stdout=subprocess.DEVNULL,
                                      preexec_fn=lambda: os.sched_setaffinity(0, {0}))
            try:
                probe(PROXY, proto)
                warm = load(proto, 1)
                before_sets = members()
                before = snapshot(daemon.pid)
                row = load(proto, seconds)
                after = snapshot(daemon.pid)
                after_sets = members()
                assert after["syscw"] - before["syscw"] >= row["ok"]
                assert daemon.poll() is None
            finally:
                stop(daemon)
            assert daemon.returncode == 0
            local = queues("router")
            print("finish", file=peer.stdin, flush=True)
            remote = json.loads(peer.stdout.readline())
            assert peer.wait(timeout=8) == 0
        finally:
            stop(peer)
        assert min(local["packets"], remote["packets"]) >= warm["ok"] + row["ok"]
        row.update(variant=build, rep=rep, cnames=2, addresses=4, warmup_ok=warm["ok"],
                   before=before, after=after, warm_sets=before_sets, kernel_sets=after_sets,
                   cpu_ticks_per_query=(after["cpu_ticks"] - before["cpu_ticks"]) / row["ok"],
                   router=local, resolver=remote, config_sha256=hashlib.sha256(yaml).hexdigest())
        print("PAIR " + json.dumps(row), flush=True)


def main():
    check_guest()
    if sys.argv[1] == "serve":
        serve()
    elif sys.argv[1] == "one":
        run(sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]))
    else:
        seconds, pairs = map(int, sys.argv[1:])
        files = [*BUILDS, "dnsstub", "dnsload", "config.yaml", "delayed-guest.py"]
        hashes = {f: hashlib.sha256(Path(f).read_bytes()).hexdigest() for f in files}
        print("BINARIES " + json.dumps(hashes), flush=True)
        print("TC " + command("tc", "-V").strip(), flush=True)
        for proto in ("udp", "tcp"):
            for rep in range(pairs):
                for build in BUILDS if rep % 2 == 0 else reversed(BUILDS):
                    subprocess.run(ISOLATED + ["one", build, proto, str(rep), str(seconds)],
                                   check=True, timeout=seconds + 60)


if __name__ == "__main__":
    main()
