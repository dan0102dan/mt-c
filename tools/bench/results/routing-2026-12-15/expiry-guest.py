"""One live ruleset run inside a disposable VM with its own network namespace."""
import hashlib, http.client, json, os, socket, struct, subprocess, sys, time
from pathlib import Path

if 'mt_pair=1' not in Path('/proc/cmdline').read_text().split():
    sys.exit('The offline benchmark VM is required')
if os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
    sys.exit('A new isolated network namespace is required')
assert [n for i,n in socket.if_nameindex()] == ['lo']
variant, cycles = sys.argv[1:]
cycles=int(cycles)
assert variant in ('baseline', 'candidate', 'sanitized')
os.environ.update(ASAN_OPTIONS='detect_leaks=1:halt_on_error=1:quarantine_size_mb=32',UBSAN_OPTIONS='halt_on_error=1')
os.sched_setaffinity(0,{2})
subprocess.run(['ip','link','set','lo','up'],check=True)
n=18000
ttl_seconds=14
wave=0
proxy=('127.0.0.1',23553)
upstream=('127.0.0.1',25399)
path='/api/v1/groups/aa000001/rules?save=false'
sets={'mt_aa000001_4': (socket.AF_INET,'10.101.0.0',32), 'mt_aa000001_6':(socket.AF_INET6,'2001:db8:101::',128)}
def sha(data):
    return hashlib.sha256(data).hexdigest()
def address_list():
    def addresses(af,base,prefix):
        first=int.from_bytes(socket.inet_pton(af,base),'big')
        return [(first+wave*n+i+1).to_bytes(prefix//8,'big') for i in range(n)]
    return [addresses(*v) for v in sets.values()]
def sample(pid):
    root=Path('/proc')/str(pid)
    fields=(root/'stat').read_text().split(')',1)[1].split()
    row={'ticks':int(fields[11])+int(fields[12]),'fds':len(list((root/'fd').iterdir()))}
    for line in (root/'status').read_text().splitlines():
        key,_,value=line.partition(':')
        if key in ('VmRSS','VmHWM','RssAnon'):row[key]=int(value.split()[0])
    return row
def api(body=None):
    conn=http.client.HTTPConnection('127.0.0.1',8080,timeout=30)
    try:
        conn.request('PUT' if body else 'GET', path, body,{'Content-Type':'application/json','Connection':'close'})
        res=conn.getresponse()
        raw=res.read()
        assert res.status==200,(res.status,raw[:140])
        return raw
    finally:
        conn.close()
def check_sets(active,started):
    floor=ttl_seconds-int(time.monotonic()-started)-5
    seen={}
    ttl=[]
    for line in subprocess.check_output(['ipset','save'],text=True,timeout=20).splitlines():
        f=line.split()
        if len(f)<2 or f[1] not in sets: continue
        k=f[1]
        if f[0]=='create':
            assert k not in seen
            seen[k]=set()
        if f[0]!='add':continue
        af,_,bits=sets[k]
        host,slash,prefix=f[2].partition('/')
        assert not slash or int(prefix)==bits
        packed=socket.inet_pton(af,host)
        assert packed not in seen[k]
        seen[k].add(packed)
        ttl.append(int(f[f.index('timeout')+1]))
    assert set(seen)==set(sets),list(seen)
    for k in seen:
        assert seen[k]==(expected[k] if active else set()),(k,len(seen[k]),active)
    if active: assert floor<=min(ttl)<=max(ttl)<=ttl_seconds,(floor,min(ttl),max(ttl))
    return {'sizes':[len(seen[k]) for k in sets], 'ttl_range':[min(ttl),max(ttl)] if ttl else [], 'minimum_ttl':floor}
def dns_name(name):
    return b''.join(bytes([len(label)])+label.encode('ascii') for label in name.split('.'))+b'\0'
def rr(name,kind,data):
    return name+struct.pack('!HHIH',kind,1,ttl_seconds,len(data))+data
def prime(ipv4,ipv6):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as server:
        client.settimeout(4)
        server.settimeout(4)
        server.bind(upstream)
        client.connect(proxy)
        for i in range(n):
            name=dns_name(f'a{wave:02d}{i//10000}.d{i%10000:06d}.bench.example.com')
            alias=dns_name(f'b{wave:02d}{i:06d}.cache.example.net')
            target=dns_name(f'c{wave:02d}{i:06d}.cache.example.net')
            question=name+struct.pack('!HH',1,1)
            query=struct.pack('!6H',i,0x0100,1,0,0,0)+question
            client.send(query)
            data,peer=server.recvfrom(4096)
            assert data==query
            records=rr(name,5,alias)+rr(alias,5,target)+rr(target,1,ipv4[i])+rr(target,28,ipv6[i])
            response=struct.pack('!6H',i,0x8180,1,4,0,0)+question+records
            assert len(response)<=512
            server.sendto(response,peer)
            assert client.recv(4096)==response
def main():
    global wave,expected
    cfg=Path('/tmp/ttl-rules.yaml')
    orig=Path('config.yaml').read_bytes()
    for a,b in [(b'additionalTTL: 1h0m0s',b'additionalTTL: 0s'),(b'disableDropAAAA: false',b'disableDropAAAA: true')]:
        assert orig.count(a)==1
        orig=orig.replace(a,b)
    cfg.write_bytes(orig)
    result={'variant':variant,'daemon':sha(Path(variant).read_bytes()),'config':sha(orig),'waves':[]}
    proc=subprocess.Popen(['./'+variant,'--config',str(cfg)],preexec_fn=lambda:os.sched_setaffinity(0,{0}))
    try:
        deadline=time.monotonic()+20
        while True:
            assert proc.poll() is None,proc.returncode
            try:
                raw=api()
                break
            except ConnectionRefusedError:
                assert time.monotonic()<deadline
                time.sleep(.02)
        original=json.loads(raw)
        rules=original['rules']
        assert len(rules)==10000
        for i,r in enumerate(rules):
            assert r['rule']==f'd{i:06d}.bench.example.com' and r['type']=='namespace' and r['enable']
        empty={'rules':[dict(r,rule=f'd{i:06d}.spare.example.com') for i,r in enumerate(rules)]}
        encode=lambda model:json.dumps(model,separators=(',',':')).encode()
        empty_bytes,restore_bytes=map(encode,[empty,original])
        result['initial']=sample(proc.pid)
        t0=time.monotonic()
        for wave in range(cycles):
            ip4,ip6=address_list()
            expected={key:set(values) for key,values in zip(sets,(ip4,ip6))}
            started=time.monotonic()
            item={'wave':wave,'start_s':round(started-t0,3)}
            prime(ip4,ip6)
            item['dns_ok']=n
            item['primed']=check_sets(True,started)
            item['filled']=sample(proc.pid)
            assert json.loads(api(empty_bytes))==empty
            item['cleared']=check_sets(False,started)
            assert json.loads(api(restore_bytes))==original
            item['repopulated']=check_sets(True,started)
            item['after_restoring']=sample(proc.pid)
            item['preexpiry_s']=round(time.monotonic()-started,3)
            assert item['preexpiry_s'] < ttl_seconds-1, item
            print('PRIMED',variant,wave,item['preexpiry_s'],flush=True)
            due=t0+30*(wave+1)+1.0
            assert due>time.monotonic()+ttl_seconds
            time.sleep(max(0,due-time.monotonic()))
            item['expired']=check_sets(False,started)
            # A configuration round trip requires an actual cache lookup with an empty result.
            assert json.loads(api(empty_bytes))==empty
            assert json.loads(api(restore_bytes))==original
            item['after_recheck']=check_sets(False,started)
            item['after_expiry']=sample(proc.pid)
            result['waves'].append(item)
            print('EXPIRED',variant,wave,item['after_expiry']['VmRSS'],item['after_expiry']['fds'],flush=True)
        assert json.loads(api())==original
        result['final']=sample(proc.pid)
    finally:
        if proc.poll() is None:proc.terminate()
        proc.wait(timeout=20)
    assert proc.returncode==0,proc.returncode
    print('EXPIRY '+json.dumps(result,separators=(',',':')),flush=True)
main()
