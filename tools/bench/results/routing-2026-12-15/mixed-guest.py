"""Mixed DNS and subscription endurance test for an isolated Linux guest."""
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time


IDS = ('10000001', '10000002')
URL = 'http://127.0.0.1:18300'
PROXY = '127.0.0.1:23553'
UPSTREAM = '127.0.0.1:25399'
FREQUENCIES = {'udp': 512, 'tcp': 128}
DURATION = 42
RULES = 2048
PATTERNS = {
    name: [f'd{i:06d}.{name}.example.com' for i in range(RULES)]
    for name in ('bench', 'spare')
}
LISTS = {
    name: ''.join(f'DOMAIN-SUFFIX,{host}\n' for host in hosts).encode()
    for name, hosts in PATTERNS.items()
}
FIELDS = ('VmRSS', 'RssAnon', 'VmHWM', 'Private_Dirty', 'fds', 'sockets', 'timers', 'Threads')


def settings():
    base = Path('config.yaml').read_text().split('\ngroups:', 1)[0]
    assert 'additionalTTL: 1h0m0s' in base and 'disableRemap53: true' in base
    text = base.replace('additionalTTL: 1h0m0s', 'additionalTTL: 0s')
    text += '\ngroups: []\nsubscriptions:\n'
    for key, name in zip(IDS, ('stable', 'rotating')):
        text += f'''  - id: {key}
    name: {name}
    interface: blackhole
    enable: true
    url: "{URL}/{name}"
    interval: 4
'''
    return text


def stage(i):
    return ('bench', 'spare', 'bench', 'missing')[i % 4]


class Lists(BaseHTTPRequestHandler):
    requests = {'/stable': 0, '/rotating': 0}

    def log_message(self, *args):
        pass

    def do_GET(self):
        n = self.requests[self.path]
        self.requests[self.path] += 1
        state = 'bench' if self.path == '/stable' else stage(n)
        body = LISTS.get(state, b'')
        self.send_response(200 if body else 404)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def check_models(step, previous):
    assert list(Lists.requests.values()) == [step + 1, step + 1], Lists.requests
    conn = http.client.HTTPConnection('127.0.0.1', 8080, timeout=5)
    try:
        conn.request('GET', '/api/v1/subscriptions')
        res = conn.getresponse()
        assert res.status == 200, res.status
        models = json.loads(res.read())['subscriptions']
    finally:
        conn.close()
    assert tuple(model['id'] for model in models) == IDS
    current = []
    for i, model in enumerate(models):
        rules = model['rules']
        expected = 'spare' if i and stage(step) == 'spare' else 'bench'
        expected_rows = LISTS[expected].decode().splitlines()
        assert [r['rule'] for r in rules] == expected_rows, (step, i, len(rules), rules[:1])
        assert all(r['type'] == 'namespace' and r['enable'] for r in rules)
        ids = [r['id'] for r in rules]
        assert len(set(ids)) == RULES
        if previous and (i == 0 or step % 4 in (0, 3)):
            assert ids == previous[i]
        current.append(ids)
    return current


def check_sets(step, live):
    members = {}
    for line in subprocess.check_output(['ipset', 'save'], text=True).splitlines():
        fields = line.split()
        if fields and fields[0] == 'create':
            members[fields[1]] = set()
        if fields and fields[0] == 'add':
            members[fields[1]].add(fields[2])
            assert 1 <= int(fields[fields.index('timeout') + 1]) <= 5, line
    for index, key in enumerate(IDS):
        active = live and (index == 0 or stage(step) != 'spare')
        for family, prefix in (('4', '10.99.0.'), ('6', 'fd00::')):
            want = {prefix + str(i) for i in range(1, 5)} if active else set()
            got = members['mt_' + key + '_' + family]
            assert got == want, (step, key, family, want, got)


def snapshot(pid):
    proc = Path(f'/proc/{pid}')
    fields = {}
    for name in ('status', 'smaps_rollup'):
        for line in (proc / name).read_text().splitlines():
            k, _, v = line.partition(':')
            if k in FIELDS:
                fields[k] = int(v.split()[0])
    links = []
    for path in (proc / 'fd').iterdir():
        try:
            links.append(os.readlink(path))
        except FileNotFoundError:
            pass  # an active exchange can end during enumeration
    fields.update(fds=len(links), sockets=sum(s.startswith('socket:') for s in links),
                  timers=links.count('anon_inode:[timerfd]'))
    return [fields[k] for k in FIELDS]


def until(target):
    time.sleep(max(0, target - time.monotonic()))


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def sample(daemon, step, start, prev):
    origin = start + 60 * step
    until(origin + 2)
    ids = check_models(step, prev)
    queries = {}
    try:
        for proto, rate in FREQUENCIES.items():
            queries[proto] = subprocess.Popen([
                './dnsload', '-server', PROXY, '-proto', proto, '-duration', f'{DURATION}s',
                '-concurrency', '4', '-qps', str(rate), '-ndomains', str(RULES),
                '-pattern', f'{proto}{step:03d}.d%06d.bench.example.com.'
            ], stdout=subprocess.PIPE)
        until(origin + 25)
        check_sets(step, True)
        stats = {'round': step + 1, 'rotating': stage(step), 'active': snapshot(daemon.pid)}
        for proto, process in queries.items():
            result = json.loads(process.communicate(timeout=30)[0])
            assert process.returncode == 0 and result['ok'] == result['sent'] > 0, result
            assert result['errors'] == result['invalid'] == result['timeouts'] == 0, result
            assert result['ok'] > 0.99 * DURATION * FREQUENCIES[proto], result
            stats[proto] = result['ok']
        check_sets(step, True)
        stats['drained'] = snapshot(daemon.pid)
        until(origin + 58)
        check_sets(step, False)
        stats['idle'] = snapshot(daemon.pid)
        stats['elapsed'] = round(time.monotonic() - start, 3)
        print('ROUND', json.dumps(stats), flush=True)
        return ids
    finally:
        for process in queries.values():
            stop(process)


def run(variant, minutes, directory):
    config = Path(directory) / 'mixed.yaml'
    config.write_text(settings())
    print('START', json.dumps(dict(variant=variant, minutes=minutes, fields=FIELDS,
          config=hashlib.sha256(config.read_bytes()).hexdigest(),
          daemon=hashlib.sha256(Path(variant).read_bytes()).hexdigest())), flush=True)
    os.sched_setaffinity(0, {2})
    with HTTPServer(('127.0.0.1', 18300), Lists) as server:
        processes = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            os.sched_setaffinity(0, {1})
            stub = subprocess.Popen(['./dnsstub', '-listen', UPSTREAM, '-compress',
                                     '-cname', '2', '-answer-count', '4', '-also-aaaa', '-ttl', '5'])
            processes.append(stub)
            subprocess.run(['./dnsload', '-server', UPSTREAM, '-mode', 'probe',
                            '-probe-limit', '10s'], timeout=15, check=True)
            os.sched_setaffinity(0, {0})
            start = time.monotonic()
            daemon = subprocess.Popen(['./' + variant, '--config', str(config)])
            processes.append(daemon)
            os.sched_setaffinity(0, {2})
            previous = None
            for i in range(minutes):
                previous = sample(daemon, i, start, previous)
            assert daemon.poll() is None and stub.poll() is None
            stop(daemon)
            assert daemon.returncode == 0
            print('CLEAN', json.dumps(Lists.requests), flush=True)
        finally:
            for process in reversed(processes):
                stop(process)
            server.shutdown()


if __name__ == '__main__':
    if not __debug__ or 'mt_mixed=1' not in Path('/proc/cmdline').read_text().split():
        sys.exit('Use a disposable guest with mt_mixed=1 on its kernel command line.')
    if os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
        sys.exit('Run under unshare --net in the disposable guest.')
    build, count = sys.argv[1:]
    assert build in ('baseline', 'candidate', 'sanitized') and int(count) > 0
    os.environ.update(GOMAXPROCS='1', ASAN_OPTIONS='detect_leaks=1:halt_on_error=1:quarantine_size_mb=32',
                      UBSAN_OPTIONS='halt_on_error=1')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    with tempfile.TemporaryDirectory() as temp:
        run(build, int(count), temp)
