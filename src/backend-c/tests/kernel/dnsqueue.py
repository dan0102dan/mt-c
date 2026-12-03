#!/usr/bin/env python3
"""NFQUEUE integration, only inside an isolated network namespace.

    sudo unshare --net python3 tests/kernel/dnsqueue.py build/host/dnsqueue-peer

Uses production queue/rule code, IPv4/IPv6 router and forwarded external DNS,
unchanged payloads, terminal-hook ordering, fail-open pressure, graceful drain,
and queue-bypass after SIGKILL. Missing capabilities/modules are failures; CI
must not turn unavailable kernel coverage into a passing skip.
"""

import json
import os
import queue
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
import time


def endpoint(port):
    sockets = {}
    selector = selectors.DefaultSelector()
    selector.register(sys.stdin, selectors.EVENT_READ)
    for family, address in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        sock.bind((address, port))
        sockets[family] = sock
        selector.register(sock, selectors.EVENT_READ)
    print(json.dumps({"ready": os.getpid()}), flush=True)
    while True:
        for key, _ in selector.select():
            if key.fileobj is sys.stdin:
                line = sys.stdin.readline()
                if not line:
                    return
                command = json.loads(line)
                sock = sockets[socket.AF_INET6 if command["family"] == 6 else socket.AF_INET]
                data = bytes.fromhex(command["data"])
                for _ in range(command.get("repeat", 1)):
                    sock.sendto(data, (command["to"], command["port"]))
                print(json.dumps({"sent": command.get("repeat", 1)}), flush=True)
            else:
                data, peer = key.fileobj.recvfrom(65535)
                print(json.dumps({"data": data.hex(), "source": peer[0], "port": peer[1]}), flush=True)


class Peer:
    def __init__(self, argv, json_lines=False):
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     text=True, bufsize=1)
        self.lines = queue.Queue()
        self.json_lines = json_lines

        def reader():
            for line in self.proc.stdout:
                self.lines.put(json.loads(line) if self.json_lines else line.strip())
            self.lines.put(None)

        self.thread = threading.Thread(target=reader, daemon=True)
        self.thread.start()

    def wait(self, predicate, timeout=8):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                value = self.lines.get(timeout=max(0.001, deadline - time.monotonic()))
            except queue.Empty:
                break
            if value is None:
                raise AssertionError(f"process exited unexpectedly: {self.proc.args}")
            if predicate(value):
                return value
        raise AssertionError(f"timed out waiting for {self.proc.args}")

    def send(self, command):
        self.proc.stdin.write((json.dumps(command) if self.json_lines else command) + "\n")
        self.proc.stdin.flush()

    def command(self, command):
        self.send(command)
        return self.wait(lambda line: line.startswith(command.split()[0] + " "))

    def pause(self):
        self.proc.send_signal(signal.SIGSTOP)
        # kill(SIGSTOP) only posts the signal. Wait until servicing has really
        # stopped before sending a known number of packets into the queue.
        pid, status = os.waitpid(self.proc.pid, os.WUNTRACED)
        assert pid == self.proc.pid and os.WIFSTOPPED(status), "listener exited before pause"

    def terminate(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGCONT)
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)


def run(*argv):
    return subprocess.check_output(argv, text=True, stderr=subprocess.STDOUT)


def configure_endpoint(peer, host_if, peer_if, router4, endpoint4, router6, endpoint6):
    pid = peer.wait(lambda event: "ready" in event)["ready"]
    run("ip", "link", "add", host_if, "type", "veth", "peer", "name", peer_if)
    run("ip", "link", "set", peer_if, "netns", str(pid))
    run("ip", "addr", "add", router4 + "/24", "dev", host_if)
    run("ip", "-6", "addr", "add", router6 + "/64", "dev", host_if, "nodad")
    run("ip", "link", "set", host_if, "up")

    def child(*args):
        return run("nsenter", "-t", str(pid), "-n", "ip", *args)

    child("link", "set", "lo", "up")
    child("addr", "add", endpoint4 + "/24", "dev", peer_if)
    child("-6", "addr", "add", endpoint6 + "/64", "dev", peer_if, "nodad")
    child("link", "set", peer_if, "up")
    child("route", "add", "default", "via", router4)
    child("-6", "route", "add", "default", "via", router6)


def answer(ident, extra_label_bytes=0):
    # A and AAAA must both remain byte-for-byte unchanged in passive mode.
    return struct.pack("!HHHHHH", ident, 0x8180, 1, 2, 0, 0) + (
        bytes([1 + extra_label_bytes]) + b"a" * (1 + extra_label_bytes) + b"\x04test\0\0\x01\0\x01" +
        b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x63"
        b"\xc0\x0c\0\x1c\0\x01\0\0\0\x3c\0\x10"
        b"\x20\x01\x0d\xb8" + b"\0" * 11 + b"\x63")


def received(client, expected):
    ident = expected[:2].hex()
    result = client.wait(lambda event: event.get("data", "").startswith(ident))
    assert result["data"] == expected.hex(), "NFQUEUE changed the DNS payload"
    assert result["port"] == 53, "DNS source port changed"


def seen(helper, ident, expected):
    result = helper.command(f"seen {ident}")
    assert result == f"seen {ident} {expected}", result


def terminal(tool):
    rules = run(tool, "-t", "mangle", "-S", "POSTROUTING").splitlines()
    assert rules[-1] == "-A POSTROUTING -j MT_DNSQ", rules


def counter(tool, mark):
    dump = run(tool + "-save", "-c", "-t", "mangle")
    for line in dump.splitlines():
        if "-A POSTROUTING " in line and "-j MARK " in line and mark in line:
            return int(re.match(r"\[(\d+):", line).group(1))
    raise AssertionError(f"foreign mark rule missing: {dump}")


def queue_state():
    with open("/proc/net/netfilter/nfnetlink_queue", encoding="ascii") as state:
        for line in state:
            fields = line.split()
            if fields and fields[0] == "3553":
                return {"total": int(fields[2]), "user_dropped": int(fields[6])}
    raise AssertionError("NFQUEUE listener disappeared")


def wait_queue_size(size):
    deadline = time.monotonic() + 3
    while True:
        state = queue_state()
        if state["total"] == size:
            return state
        assert time.monotonic() < deadline, f"NFQUEUE did not reach {size}: {state}"
        time.sleep(0.01)


def integration(binary):
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise SystemExit("Refusing host network namespace; run under unshare --net")
    peers = []
    local = []
    try:
        run("ip", "link", "set", "lo", "up")
        run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
        script = os.path.abspath(__file__)
        client = Peer(["unshare", "--net", sys.executable, script, "--endpoint", "20053"], True)
        peers.append(client)
        server = Peer(["unshare", "--net", sys.executable, script, "--endpoint", "53"], True)
        peers.append(server)
        configure_endpoint(client, "mt-q-lan", "mt-q-client", "192.0.2.1", "192.0.2.2", "fd42:1::1", "fd42:1::2")
        configure_endpoint(server, "mt-q-wan", "mt-q-server", "198.51.100.1", "198.51.100.53", "fd42:2::1", "fd42:2::53")
        for tool in ("iptables", "ip6tables"):
            run(tool, "-t", "mangle", "-A", "POSTROUTING", "-p", "udp", "--sport", "53",
                "-j", "MARK", "--set-mark", "0x5a")
        helper = Peer([os.path.abspath(binary)])
        peers.append(helper)
        helper.wait(lambda line: line == "ready")
        collision = subprocess.run([os.path.abspath(binary)], input="", text=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        assert collision.returncode != 0, "another listener stole the live queue"
        for tool in ("iptables", "ip6tables"):
            terminal(tool)
        for family in (4, 6):
            sock = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM)
            local.append(sock)
            if family == 6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind(("0.0.0.0" if family == 4 else "::", 53))
            payload = answer(100 + family)
            sock.sendto(payload, ("192.0.2.2" if family == 4 else "fd42:1::2", 20053))
            received(client, payload)
            seen(helper, 100 + family, 1)
            # Kernel NFQA_PAYLOAD and the final nlmsg can omit tail padding.
            # Exercise each nonzero remainder with real odd-length DNS data.
            for extra in (1, 2, 3):
                ident = 1000 + family * 10 + extra
                payload = answer(ident, extra)
                sock.sendto(payload, ("192.0.2.2" if family == 4 else "fd42:1::2", 20053))
                received(client, payload)
                seen(helper, ident, 1)
            payload = answer(200 + family)
            server.send({"family": family, "to": "192.0.2.2" if family == 4 else "fd42:1::2",
                         "port": 20053, "data": payload.hex()})
            server.wait(lambda event: "sent" in event)
            received(client, payload)
            seen(helper, 200 + family, 1)
        for tool in ("iptables", "ip6tables"):
            assert counter(tool, "0x5a") >= 2, "foreign mangle rule was bypassed"
            # A foreign append after the old jump must precede it after rebuild.
            run(tool, "-t", "mangle", "-A", "POSTROUTING", "-p", "udp", "--sport", "53",
                "-j", "MARK", "--set-mark", "0x5b")
        assert helper.command("rebuild") == "rebuild ok"
        for family, sock in zip((4, 6), local):
            tool = "iptables" if family == 4 else "ip6tables"
            terminal(tool)
            payload = answer(300 + family)
            sock.sendto(payload, ("192.0.2.2" if family == 4 else "fd42:1::2", 20053))
            received(client, payload)
            assert counter(tool, "0x5b") >= 1, "appended foreign rule was bypassed"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", 0)); receiver.settimeout(3)
            payload = answer(400)
            local[0].sendto(payload, receiver.getsockname())
            assert receiver.recv(65535) == payload
            seen(helper, 400, 0)
        # Stop with responses already waiting: rules are removed first, then
        # queued packets are accepted before the queue socket is closed.
        helper.pause()
        payload = answer(450)
        server.send({"family": 4, "to": "192.0.2.2", "port": 20053,
                     "data": payload.hex(), "repeat": 16})
        server.wait(lambda event: event.get("sent") == 16)
        wait_queue_size(16)
        helper.send("stop")
        helper.proc.send_signal(signal.SIGCONT)
        assert helper.wait(lambda line: line.startswith("stop ")) == "stop ok"
        for _ in range(16):
            received(client, payload)
        for tool in ("iptables", "ip6tables"):
            assert "MT_DNSQ" not in run(tool + "-save", "-t", "mangle")
        payload = answer(500)
        local[0].sendto(payload, ("192.0.2.2", 20053)); received(client, payload)
        seen(helper, 500, 0)
        assert helper.command("start-pressure") == "start-pressure ok"
        # Test-only kernel limit 32 separates queue-full FAIL_OPEN from socket
        # overflow (which can drop packets on old kernels) and UDP client loss.
        helper.pause()
        flood = answer(30000)
        server.send({"family": 4, "to": "192.0.2.2", "port": 20053,
                     "data": flood.hex(), "repeat": 32})
        server.wait(lambda event: event.get("sent") == 32)
        assert wait_queue_size(32)["user_dropped"] == 0, "netlink receive buffer overflowed before kernel queue filled"
        payload = answer(30001)
        server.send({"family": 4, "to": "192.0.2.2", "port": 20053, "data": payload.hex()})
        server.wait(lambda event: "sent" in event)
        received(client, payload)
        assert queue_state() == {"total": 32, "user_dropped": 0}, "pressure probe did not exercise the kernel queue limit"
        helper.proc.send_signal(signal.SIGCONT)
        wait_queue_size(0)
        seen(helper, 30000, 32)
        seen(helper, 30001, 0)
        stats = helper.command("stats").split()
        assert stats[1] == "1" and stats[-1] == "0", stats
        # SIGKILL leaves queue-bypass rules in place. Only future packets are
        # asserted: the kernel may drop packets already queued at termination.
        helper.proc.kill(); helper.proc.wait(timeout=3)
        for family, sock in zip((4, 6), local):
            payload = answer(600 + family)
            sock.sendto(payload, ("192.0.2.2" if family == 4 else "fd42:1::2", 20053))
            received(client, payload)
        # A later foreign DROP policy must remove an already active observer,
        # not merely fail a rebuild while its ACCEPT verdict still bypasses it.
        helper = Peer([os.path.abspath(binary)])
        peers.append(helper)
        helper.wait(lambda line: line == "ready")
        run("iptables", "-t", "mangle", "-P", "POSTROUTING", "DROP")
        assert helper.command("rebuild") != "rebuild ok"
        assert helper.proc.wait(timeout=5) != 0
        for tool in ("iptables", "ip6tables"):
            assert "MT_DNSQ" not in run(tool + "-save", "-t", "mangle")
        assert "-P POSTROUTING DROP" in run("iptables", "-t", "mangle", "-S", "POSTROUTING")
        print("PASS real NFQUEUE: IPv4/IPv6, router/external DNS, unchanged bytes including odd lengths, foreign mangle ordering, loopback exclusion, drain, fail-open pressure, crash bypass, changed-policy teardown")
    finally:
        for peer in reversed(peers):
            peer.terminate()
        for sock in local:
            sock.close()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--endpoint":
        endpoint(int(sys.argv[2]))
    elif len(sys.argv) == 2:
        integration(sys.argv[1])
    else:
        raise SystemExit(__doc__)
