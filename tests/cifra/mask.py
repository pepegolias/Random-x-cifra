#!/usr/bin/env python3
"""Verify the new 640-byte VM finalization against independent libargon2."""
import argparse,hashlib,json,subprocess
from pathlib import Path
from argon_reference import A

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--driver',default='build-cifra/cifra-test-driver');ap.add_argument('--report')
    a=ap.parse_args();driver=str(Path(a.driver).resolve());key=bytes(i%251 for i in range(640));block=b'public-wide-mask-test-v7'
    rows=[bytes.fromhex(x) for x in subprocess.check_output([driver,'masktrace',key.hex(),block.hex()],text=True,timeout=600).splitlines()]
    checks=[]
    def check(ok,name):
        assert ok,name
        checks.append(name);print('PASS: '+name,flush=True)
    check(len(rows)==17,'VM trace contains seed, seven transitions, final registers and mask')
    check(rows[0]==A('RXC/INPUT/v4',block,64),'initial VM seed matches independent Argon2id')
    for i in range(7):
        check(rows[2+2*i]==A('RXC/CHAIN/v4',rows[1+2*i],64),f'VM transition {i} matches independent Argon2id')
    check(len(rows[-1])==640 and rows[-1]==A('RXC/FINAL/v4',rows[-2],640),'final mask is direct Argon2id output of 640 bytes')
    small=A('RXC/FINAL/v4',rows[-2],32)
    check(rows[-1][:32]!=small,'mask is not a 32-byte final digest followed by padding')
    report={'checks':checks,'mask_bytes':640,'mask_sha256':hashlib.sha256(rows[-1]).hexdigest(),'test_inputs_only':True}
    if a.report:Path(a.report).write_text(json.dumps(report,indent=2)+'\n')
    print(f'PASS: {len(checks)} VM-mask checks',flush=True)
if __name__=='__main__':main()
