#!/usr/bin/env python3
"""CLI/format rejection, independent CTR vectors and durable IV allocation."""
import argparse,json,struct,subprocess,tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--binary',default='build-cifra/randomx-cifra')
    ap.add_argument('--driver',default='build-cifra/cifra-test-driver');ap.add_argument('--report');a=ap.parse_args()
    binary=str(Path(a.binary).resolve());driver=str(Path(a.driver).resolve());checks=[]
    def check(ok,name):
        assert ok,name
        checks.append(name);print('PASS: '+name,flush=True)
    with tempfile.TemporaryDirectory(prefix='rxc-cli-v10-',dir=Path.cwd()) as tmp:
        p=Path(tmp);(p/'key').write_bytes(bytes(1280));(p/'target').write_bytes(bytes(1280));(p/'short').write_bytes(b'short');(p/'plain').write_bytes(b'hello')
        token=b'RXIV0010'+struct.pack('<III',20260923,1,7)+bytes(range(256))*4;(p/'user.iv').write_bytes(token)
        blob=b'RXCIFR10'+struct.pack('<4IQ',10,1048576,3,4,0)+bytes(1312)+struct.pack('<4I',20260923,1,7,0)+bytes(1024)+bytes(32)
        assert len(blob)==2416
        (p/'file.rxc').write_bytes(blob)
        def run(name,*args,code=1):
            r=subprocess.run([binary,*args],cwd=p,text=True,capture_output=True,timeout=10)
            assert r.returncode==code,(name,r.stdout,r.stderr,r.returncode)
            assert not (p/'out').exists() and not (p/'new.target').exists()
            check(True,name);return r
        seal=['seal','--in','plain','--out','out','--key','key','--target-out','new.target','--iv-user','user.iv','--iv-state','state']
        run('metadata inspection is clearly unauthenticated','info','--in','file.rxc',code=0)
        run('removed puzzle command','solve','--in','file.rxc','--out','out')
        run('removed candidates option','seal','--in','plain','--out','out','--candidates','2')
        for flag in ('--key','--target-out','--iv-user','--iv-state'):
            opts=seal.copy();at=opts.index(flag);del opts[at:at+2];run('seal requires '+flag,*opts)
        run('unlock requires target','unlock','--in','file.rxc','--out','out','--key','key')
        run('unlock requires key','unlock','--in','file.rxc','--out','out','--target','target')
        run('no stored-state bypass option','unlock','--in','file.rxc','--out','out','--key','key','--target','target','--material','short')
        run('short target rejected','unlock','--in','file.rxc','--out','out','--key','key','--target','short')
        (p/'old.target').write_bytes(bytes(32))
        run('old 32-byte target rejected','unlock','--in','file.rxc','--out','out','--key','key','--target','old.target')
        run('short key rejected','unlock','--in','file.rxc','--out','out','--key','short','--target','target')
        opts=seal.copy();opts[opts.index('--target-out')+1]='out';run('target and ciphertext must differ',*opts)
        opts=seal.copy();opts[opts.index('--iv-state')+1]='key';run('journal cannot use the key path',*opts)
        opts=seal.copy();opts[opts.index('--iv-user')+1]='short';run('malformed IV assignment rejected',*opts)
        for length in (0,16,1279,1281):
            (p/'bad.salt').write_bytes(bytes(length))
            run(f'salt length {length} rejected before work',*seal,'--salt','bad.salt')
            check(not (p/'state').exists(),'invalid salt consumes no IV reservation')
        (p/'salt').write_bytes(bytes(1280))
        opts=seal.copy();opts[opts.index('--iv-state')+1]='salt'
        run('journal cannot use salt input path',*opts,'--salt','salt')
        (p/'old.iv').write_bytes(b'RXIV0006'+struct.pack('<III',20260923,1,7)+bytes(12))
        opts=seal.copy();opts[opts.index('--iv-user')+1]='old.iv';run('legacy IV96 assignment rejected',*opts)
        for command,size in [('ivgen',1024),('saltgen',1280)]:
            (p/(command+'.bin')).write_bytes(bytes(size)) # network generation is covered by entropy.py
            run(command+' preserves existing output',command,'--out',command+'.bin')
        opts=seal.copy();opts[opts.index('--target-out')+1]='target';run('existing target preserved',*opts)
        check((p/'target').read_bytes()==bytes(1280),'existing credentials unchanged')
        run('iv-derive has no default central IV','iv-derive','--day','2026-09-23','--group','1','--user','7','--out','out')
        (p/'root.iv').write_bytes(bytes(1024))
        (p/'old.root').write_bytes(bytes(12))
        run('12-byte daily root rejected','iv-derive','--central-iv','old.root','--day','2026-09-23','--group','1','--user','7','--out','out')
        for date in ('2026-02-29','2026-13-01','2026-00-01','2026-01-00','2026/09/23'):
            run('invalid date '+date,'iv-derive','--central-iv','root.iv','--day',date,'--group','1','--user','7','--out','out')
        for ident in ('0','-1','4294967296','x'):
            run('invalid group ID '+ident,'iv-derive','--central-iv','root.iv','--day','2026-09-23','--group',ident,'--user','7','--out','out')
        for name,data in [('truncated',blob[:-1]),('extra bytes',blob+b'!'),('wrong memory',blob[:12]+bytes(4)+blob[16:]),('wrong version',blob[:8]+struct.pack('<I',6)+blob[12:]),('oversized',blob[:24]+b'\xff'*8+blob[32:]),('invalid tree date',blob[:1344]+bytes(4)+blob[1348:]),('zero user',blob[:1352]+bytes(4)+blob[1356:])]:
            (p/'bad.rxc').write_bytes(data);run(name,'info','--in','bad.rxc')
        for v in (1,2,3,4,5,6,7,8,9):
            (p/'old.rxc').write_bytes(f'RXCIFR0{v}'.encode()+blob[8:])
            result=run(f'legacy v{v} rejected','info','--in','old.rxc')
            assert f'{v}.0.0' in result.stderr and '10.0.0' in result.stderr
        def primitive(*opts,code=0):
            r=subprocess.run([driver,*map(str,opts)],cwd=p,text=True,capture_output=True,timeout=20)
            assert r.returncode==code,(opts,r.stdout,r.stderr,r.returncode)
            return r.stdout.strip()
        def reserve(_):
            return int(primitive('reserve','concurrent.state',token.hex()))
        with ThreadPoolExecutor(max_workers=8) as pool:
            counters=list(pool.map(reserve,range(32)))
        check(sorted(counters)==list(range(32)),'32 concurrent reservations from a fresh journal are unique and contiguous')
        check(primitive('reserve','concurrent.state',token.hex())=='32','restart resumes after the last reserved IV')
        alternate=bytearray(token);alternate[16]^=1
        check(primitive('reserve','concurrent.state',alternate.hex())=='0','another user has an independent counter')
        check(primitive('reserve','concurrent.state',token.hex())=='33','interleaved users cannot reset each other')
        check((p/'concurrent.state').stat().st_mode&0o777==0o600,'journal permissions are 0600')
        for name,data in [('legacy v6',b'RXIVLOG6'),('empty',b''),('bad magic',b'BADMAGIC'),('partial record',b'RXIVLG10'+token+b'\x00'),('skipped sequence',b'RXIVLG10'+token+struct.pack('<I',5))]:
            (p/'broken.state').write_bytes(data)
            primitive('reserve','broken.state',token.hex(),code=1)
            check((p/'broken.state').read_bytes()==data,f'{name} journal is rejected without reset or mutation')
        (p/'linked.state').symlink_to(p/'concurrent.state')
        primitive('reserve','linked.state',token.hex(),code=1)
        check(True,'symlink journals are rejected')
        for seq in (0,1,0x01020304,0xffffffff):
            expected=bytearray(token[20:])
            for i,b in enumerate(struct.pack('>I',seq)):expected[1020+i]^=b
            check(primitive('iv',token.hex(),seq)==expected.hex(),f'per-message IV formula, counter {seq}')
        primitive('iv',token.hex(),2**32,code=1)
        check(True,'message counter cannot wrap past 32 bits')
        assert not list(p.glob('*.tmp.*'))
    if a.report:Path(a.report).write_text(json.dumps({'checks':checks},indent=2)+'\n')
    print(f'PASS: {len(checks)} integration checks',flush=True)
if __name__=='__main__':main()
