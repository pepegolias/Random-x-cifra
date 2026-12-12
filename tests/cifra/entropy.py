#!/usr/bin/env python3
"""One finite regression suite: real CLI/decoder/transport with TLS I/O stubs.

Transport and platform stubs are linked only into a separate executable.
No production secret or live API response is used as a fixture.
"""
import argparse, base64, hashlib, json, os, resource, struct, subprocess, tempfile
from pathlib import Path

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--build',required=True);args=ap.parse_args()
    build=Path(args.build).resolve();fixture=build/'cifra-entropy-fixture';binary=build/'randomx-cifra'
    checks=[]
    def check(ok,name):
        assert ok,name
        checks.append(name);print('PASS: '+name,flush=True)
    def data(n):return bytes((i*173+91)%256 for i in range(n))
    def body(n):return json.dumps({'Status':200,'Data':base64.b64encode(data(n)).decode(),'Time':'2026-10-06T14:00:00Z'}).encode()
    with tempfile.TemporaryDirectory(prefix='rxc-entropy-') as tmp:
        root=Path(tmp);calls=0
        def run(command,*,chosen=None,n=1280,payload=None,code=0,http=200,interrupt=False,options=()):
            nonlocal calls
            calls+=1;folder=root/str(calls);folder.mkdir();out=folder/'output.bin';log=folder/'requests.log'
            response=folder/'response.json';response.write_bytes(body(n) if payload is None else payload)
            env=os.environ.copy();env.update(RXC_TEST_RESPONSE=str(response),RXC_TEST_LOG=str(log),RXC_TEST_LENGTH=str(n),
                RXC_TEST_HTTP=str(http),RXC_TEST_CURL=str(code),RXC_TEST_INTERRUPT='1' if interrupt else '0')
            cli=[str(fixture),command]
            if chosen is not None:
                source=folder/'chosen.txt';source.write_bytes(chosen);cli+=['--in',str(source)]
            cli+=['--out',str(out),*map(str,options)]
            p=subprocess.run(cli,env=env,capture_output=True,timeout=15)
            return p,out,log
        for n in (1,2,3,1024,1279):
            chosen=(b'\xc3\xa1\n\x00test'*(1280//8+1))[:1280-n]
            p,out,log=run('keygen',chosen=chosen,n=n)
            check(p.returncode==0 and out.read_bytes()==chosen+data(n) and out.stat().st_mode&0o777==0o600
                  and log.read_text()==f'https://csprng.xyz/v1/api?length={n}&format=base64\n',
                  f'key prefix preserved byte-for-byte; exact {n}-byte suffix, protected TLS policy and mode 0600')
        p,out,log=run('keygen',chosen=data(1280),n=1,code=60)
        check(p.returncode==0 and out.read_bytes()==data(1280) and not log.exists(),'1280-byte input copied without network')
        for chosen in (b'',data(1281)):
            p,out,log=run('keygen',chosen=chosen)
            check(p.returncode!=0 and not out.exists() and not log.exists(),f'{len(chosen)}-byte input rejected before network/output')
        p,out,log=run('keygen')
        check(p.returncode!=0 and b'--in' in p.stderr and not out.exists() and not log.exists(),'user-selected input is mandatory')
        for command,n in (('ivgen',1024),('saltgen',1280)):
            p,out,log=run(command,n=n)
            check(p.returncode==0 and (out.read_bytes()==data(n) if command=="ivgen" else out.stat().st_size==n and out.read_bytes()!=data(n))
                  and log.exists() and out.stat().st_mode&0o777==0o600,
                  f'{command}: {n} bytes published privately; salt is mixed before publication')
        encoded=base64.b64encode(data(1280)).decode()
        invalid=[('short decoded response',body(32)),('long decoded response',body(1281)),
                 ('invalid Base64 alphabet',json.dumps({'Status':200,'Data':'!'+encoded[1:]}).encode()),
                 ('missing Status',json.dumps({'Data':encoded}).encode()),
                 ('non-200 Status',json.dumps({'Status':500,'Data':encoded}).encode()),
                 ('duplicate Data',b'{"Status":200,"Data":"'+encoded.encode()+b'","Data":"'+encoded.encode()+b'"}'),
                 ('trailing JSON',body(1280)+b'{}'),('truncated JSON',body(1280)[:-1]),
                 ('oversized body',b' '*8193),('HTTP error body',b'<html>error</html>'),
                 ('string Status',json.dumps({'Status':'200','Data':encoded}).encode()),
                 ('unknown fields',json.dumps({'Status':200,'Data':encoded,'extra':1}).encode())]
        for name,payload in invalid:
            p,out,log=run('saltgen',payload=payload)
            check(p.returncode!=0 and not out.exists() and not list(out.parent.glob('*.tmp.*'))
                  and encoded.encode() not in p.stdout+p.stderr,name+' refused with no output or response leak')
        p,out,_=run('keygen',chosen=data(1279),n=1,payload=b'{"Status":200,"Data":"Wx=="}')
        check(p.returncode!=0 and not out.exists(),'noncanonical Base64 pad bits rejected')
        p,out,_=run('keygen',chosen=data(1279),n=1,payload=rb'{"Data":"Ww\u003d\u003d","Status":200}')
        check(p.returncode==0 and out.read_bytes()==data(1279)+data(1),'JSON escapes and field order decoded correctly')
        for code,http,name in ((60,200,'certificate failure'),(28,200,'timeout'),(0,302,'redirect'),(0,500,'HTTP 500')):
            p,out,_=run('saltgen',code=code,http=http)
            check(p.returncode!=0 and not out.exists(),name+' aborts without fallback')
        p,out,_=run('ivgen',n=1024,interrupt=True)
        check(p.returncode==130 and not out.exists(),'interruption propagates as exit 130 without output')
        # Existing output is checked before requesting entropy.
        existing=root/'existing';existing.write_bytes(b'keep')
        env=os.environ.copy();log=root/'should-not-query';env['RXC_TEST_LOG']=str(log)
        p=subprocess.run([str(fixture),'ivgen','--out',str(existing)],capture_output=True,env=env)
        check(p.returncode!=0 and existing.read_bytes()==b'keep' and not log.exists(),'existing output preserved before network')
        # Without provisioned credentials, seal must not request a salt or reserve an IV.
        key=root/'key';key.write_bytes(data(1280));plain=root/'plain';plain.write_bytes(b'test')
        token=root/'user.iv';token.write_bytes(b'RXIV0015'+struct.pack('<III',20261006,1,1)+data(1024))
        target=root/'target';journal=root/'journal';response=root/'response';response.write_bytes(body(1280))
        env.update(RXC_TEST_LOG=str(log),RXC_TEST_RESPONSE=str(response),RXC_TEST_LENGTH='1280',RXC_TEST_CURL='28')
        p=subprocess.run([str(fixture),'seal','--in',str(plain),'--out',str(root/'cipher'),'--key',str(key),
            '--target-out',str(target),'--iv-user',str(token),'--iv-state',str(journal)],env=env,capture_output=True)
        check(p.returncode!=0 and not log.exists() and not any(p.exists() for p in (target,journal,root/'cipher')),
              'unprovisioned seal performs no remote entropy call and publishes nothing')
        invalid_file=root/'invalid.rxc';invalid_file.write_bytes(b'invalid');target.write_bytes(data(1280))
        p=subprocess.run([str(fixture),'unlock','--in',str(invalid_file),'--out',str(root/'opened'),'--key',str(key),
                          '--target',str(target)],env=env,capture_output=True)
        check(p.returncode!=0 and not log.exists() and not (root/'opened').exists(),'unlock validation stays offline')
    p=subprocess.run([str(binary),'--version'],capture_output=True,text=True)
    check(p.returncode==0 and 'v0.17' in p.stdout and 'RXCIFR15' in p.stdout,'production version and unchanged container format')
    strings=subprocess.check_output(['strings',str(binary)])
    check(b'RXC_TEST_' not in strings,'no fixture controls embedded in production executable')
    linked=subprocess.run(['ldd',str(binary)],capture_output=True,text=True)
    check(linked.returncode==0 and 'not found' not in linked.stdout and 'libcrypto.so' in linked.stdout,'production startup dependencies resolve')
    loader=subprocess.run([str(build/'https-loader-probe')],capture_output=True,text=True)
    check(loader.returncode==0,'real libcurl is loaded after OpenSSL allocator registration')
    security=subprocess.run([str(binary),'--security-check'],capture_output=True,text=True)
    limit=resource.getrlimit(resource.RLIMIT_MEMLOCK)
    if limit[0]!=resource.RLIM_INFINITY and limit[0]<2*1024**3:
        check(security.returncode!=0,'production refuses host MEMLOCK limit without bypass')
    report={'version':'v0.17','checks':checks,'memlock':limit,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
            'live_api':'not validated: environment HTTPS proxy timed out',
            'full_production_roundtrip':'not executed: host pinning limit',
            'test_scope':'real CLI/JSON/Base64/HTTPS configuration with link-time transport and platform fixtures, never loaded by production'}
    (build/'entropy.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'PASS: {len(checks)} targeted checks',flush=True)
if __name__=='__main__':main()
