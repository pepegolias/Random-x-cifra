#!/usr/bin/env python3
"""LIVE API plus automatic salt and empty-file roundtrip; requires network and MEMLOCK."""
import argparse, hashlib, json, struct, subprocess, tempfile, time
from pathlib import Path

ap=argparse.ArgumentParser()
ap.add_argument('--binary', required=True)
ap.add_argument('--report', required=True)
args=ap.parse_args()
binary=str(Path(args.binary).resolve()); checks=[]; timings=[]
with tempfile.TemporaryDirectory(prefix='rxc-default-salt-',dir=Path.cwd()) as tmp:
    path=Path(tmp)
    def run(*options):
        start=time.monotonic()
        p=subprocess.run([binary,*options],cwd=path,text=True,capture_output=True,timeout=600)
        assert p.returncode==0,(options,p.stderr)
        timings.append({'command':options[0],'seconds':round(time.monotonic()-start,3)})
    def check(ok,label):
        assert ok,label
        checks.append(label); print('PASS: '+label,flush=True)
    (path/'empty').write_bytes(b'')
    (path/'chosen.txt').write_bytes(b'PUBLIC TEST INPUT ONLY - never use this key for real data')
    run('keygen','--in','chosen.txt','--out','key')
    run('ivgen','--out','central')
    run('iv-derive','--central-iv','central','--day','2026-09-29','--group','3','--user','9','--out','user.iv')
    run('seal','--in','empty','--out','empty.rxc','--key','key','--target-out','target','--iv-user','user.iv','--iv-state','journal')
    blob=(path/'empty.rxc').read_bytes()
    check(len(blob)==2416 and blob[:8]==b'RXCIFR10','empty file has full v10 header and tag, without padding')
    check(struct.unpack('<Q',blob[24:32])[0]==0,'empty plaintext length is zero')
    salt=blob[32:1312]
    check(len(salt)==1280 and salt!=bytes(1280),'default seal generates and stores a full 1280-byte salt')
    check(salt!=(path/'key').read_bytes(),'generated public salt is distinct from the test secret key')
    check(len(blob[1360:2384])==len((path/'central').read_bytes())==1024,'central and effective IV both equal one complete block')
    run('unlock','--in','empty.rxc','--out','recovered','--key','key','--target','target')
    check((path/'recovered').read_bytes()==b'','empty file authenticates and recovers successfully')
    check((path/'journal').read_bytes()[:8]==b'RXIVLG10' and (path/'journal').stat().st_size==1056,'default seal persists one new-format reservation')
    check(not list(path.glob('*.tmp.*')),'no staging files remain')
report={'checks':checks,'timings':timings,'binary_sha256':hashlib.sha256(Path(binary).read_bytes()).hexdigest()}
Path(args.report).write_text(json.dumps(report,indent=2)+'\n')
