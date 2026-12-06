#!/usr/bin/env python3
"""Wide-state full-width, direction, domain, and independent-equation checks."""
import argparse,hashlib,json,random,subprocess
from pathlib import Path
from wide_reference import wide_argon

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--driver',default='build-cifra/cifra-test-driver');ap.add_argument('--report')
    a=ap.parse_args();driver=str(Path(a.driver).resolve());checks=[];rng=random.Random(20260924)
    def check(ok,name):
        assert ok,name
        checks.append(name);print('PASS: '+name,flush=True)
    def run(state,domain,context,inverse=False,memory=128,passes=2,lanes=4):
        text=subprocess.check_output([driver,'wide-argon',domain,state.hex(),context.hex(),
                    'inverse' if inverse else 'forward',str(memory),str(passes),str(lanes),'test'],text=True,timeout=60)
        return bytes.fromhex(text.strip())
    cases=[bytes(1280),b'\xff'*1280,bytes(range(256))*5,rng.randbytes(1280)]
    for index,state in enumerate(cases):
        domain='RXC/WIDE-KDK/v10';context=bytes(range(16))
        got=run(state,domain,context)
        check(got==wide_argon(state,domain,context,memory=128,passes=2,lanes=4),f'independent Argon2id/Feistel equations case {index}')
        check(len(got)==1280 and run(got,domain,context,True)==state,f'all 1280 bytes recovered case {index}')
    state=cases[3];original=run(state,'RXC/WIDE-KDK/v10',b'ctx')
    for offset in (0,31,32,63,64,639,640,1279):
        altered=bytearray(state);altered[offset]^=1
        check(run(bytes(altered),'RXC/WIDE-KDK/v10',b'ctx')!=original,f'input byte {offset} participates')
    check(run(state,'RXC/WIDE-OTHER/v10',b'ctx')!=original,'separate domains change the permutation')
    check(run(state,'RXC/WIDE-KDK/v10',b'ctx2')!=original,'context changes the permutation')
    check(run(original,'RXC/WIDE-KDK/v10',b'ctx2',True)!=state,'wrong context cannot invert the test vector')
    for length in (32,640,1279,1281):
        p=subprocess.run([driver,'wide-argon','RXC/WIDE-KDK/v10',bytes(length).hex(),'','forward','128','2','4','test'],capture_output=True)
        check(p.returncode==1,f'non-1280-byte state rejected: {length}')
    report={'checks':checks,'memory_kib_for_these_unit_vectors':128,'full_cost_in_pipeline':True,
            'test_state_hex':state.hex(),'test_output_sha256':hashlib.sha256(original).hexdigest()}
    if a.report:Path(a.report).write_text(json.dumps(report,indent=2)+'\n')
    print(f'PASS: {len(checks)} wide-state checks',flush=True)
if __name__=='__main__':main()
