#!/usr/bin/env python3
"""Final checks for the new CLI/format and real memory-limit refusal only."""
import argparse,hashlib,json,resource,struct,subprocess,tempfile
from pathlib import Path
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--build',required=True);a=ap.parse_args()
    build=Path(a.build).resolve();binary=build/'randomx-cifra';checks=[]
    def check(ok,name):
        assert ok,name
        checks.append(name);print('PASS: '+name,flush=True)
    def cli(*args):return subprocess.run([str(binary),*map(str,args)],capture_output=True,text=True)
    p=cli('--version');check(p.returncode==0 and '10.1.0' in p.stdout and 'RXCIFR10' in p.stdout,'final compiled CLI version/format')
    p=subprocess.run([str(build/'cifra-hardening-tests'),'flags'],capture_output=True,text=True)
    check(p.returncode==0,'final dump-disable initialization and real pinned/DONTDUMP mapping')
    with tempfile.TemporaryDirectory(prefix='rxc-v10-final-') as tmp:
        root=Path(tmp);key=root/'key';source=root/'chosen';source.write_bytes(bytes(range(256))*5)
        p=cli('keygen','--in',source,'--out',key)
        check(p.returncode==0 and key.stat().st_size==1280 and key.stat().st_mode&0o777==0o600,'final key generation and permissions')
        token=b'RXIV0010'+struct.pack('<III',20261005,1,7)+bytes(1024)
        (root/'user.iv').write_bytes(token);(root/'plain').write_bytes(b'local synthetic test')
        (root/'target').write_bytes(bytes(1280))
        blob=b'RXCIFR10'+struct.pack('<4IQ',10,1048576,3,4,0)+bytes(1312)+struct.pack('<4I',20261005,1,7,0)+bytes(1024)+bytes(32)
        (root/'file.rxc').write_bytes(blob);p=cli('info','--in',root/'file.rxc')
        check(p.returncode==0 and 'RXCIFR10' in p.stdout,'new format parsed without authenticating metadata')
        (root/'old.rxc').write_bytes(b'RXCIFR09'+blob[8:]);p=cli('info','--in',root/'old.rxc')
        check(p.returncode!=0 and '9.0.0' in p.stderr and '10.0.0' in p.stderr,'v9 rejected with migration instruction')
        limit=resource.getrlimit(resource.RLIMIT_MEMLOCK)[0]
        if limit!=resource.RLIM_INFINITY and limit<1280*1024*1024:
            p=cli('--security-check')
            check(p.returncode!=0,'production pinning budget refused by actual MEMLOCK limit')
            (root/'salt').write_bytes(bytes(1280))
            p=cli('seal','--in',root/'plain','--out',root/'cipher','--key',key,'--target-out',root/'new.target','--iv-user',root/'user.iv','--iv-state',root/'journal','--salt',root/'salt')
            check(p.returncode!=0 and not (root/'cipher').exists() and not (root/'new.target').exists() and 'cache RandomX' in p.stderr,
                  'new seal reaches RandomX and refuses unavailable locked cache without publishing outputs')
            p=cli('unlock','--in',root/'file.rxc','--out',root/'opened','--key',key,'--target',root/'target')
            check(p.returncode!=0 and not (root/'opened').exists() and 'cache RandomX' in p.stderr,
                  'new unlock reaches RandomX and creates no plaintext on locked-cache allocation failure')
    symbols=subprocess.check_output(['nm',str(binary)],text=True)
    check('__stack_chk_fail' in symbols,'stack-protector runtime present in final executable')
    frames=[]
    for file in (build/'src').glob('*.su'):
        for line in file.read_text().splitlines():
            fields=line.split('\t')
            if len(fields)>=3 and fields[1].isdigit():frames.append((int(fields[1]),fields[0]))
    (build/'stack-frames.txt').write_text('\n'.join(f'{n}\t{name}' for n,name in sorted(frames,reverse=True))+'\n')
    check(not any(n>1024 and 'Argon2Generator::Argon2Generator' in name for n,name in frames),'64-KiB generator payload removed from ordinary stack')
    report={'version':'10.0.0','checks':checks,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
            'memlock':resource.getrlimit(resource.RLIMIT_MEMLOCK),'full_production_roundtrip':'not executed: host pinning limit'}
    (build/'release-smoke.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'PASS: {len(checks)} final CLI/build checks',flush=True)
if __name__=='__main__':main()
