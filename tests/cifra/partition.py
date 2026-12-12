#!/usr/bin/env python3
"""Current RXCIFR15 paths: masked BLAKE2b, HKDF, KDK lifetime, keyed Argon2.
References: Python hashlib/hmac and independent system libargon2.
Does not reduce production costs; only the low-level test driver accepts costs.
"""
import argparse
import ctypes as C
import ctypes.util
import hashlib
import hmac
import json
from pathlib import Path
import random
import re
import struct
import subprocess

def expand(key, info, length):
    out, previous = b'', b''
    for i in range(1, (length+63)//64+1):
        previous = hmac.new(key, previous+info+bytes([i]), hashlib.blake2b).digest()
        out += previous
    return out[:length]

class Context(C.Structure):
    _fields_ = [(name, typ) for name,typ in (
        ('out',C.c_void_p),('outlen',C.c_uint32),('pwd',C.c_void_p),('pwdlen',C.c_uint32),
        ('salt',C.c_void_p),('saltlen',C.c_uint32),('secret',C.c_void_p),('secretlen',C.c_uint32),
        ('ad',C.c_void_p),('adlen',C.c_uint32),('t_cost',C.c_uint32),('m_cost',C.c_uint32),
        ('lanes',C.c_uint32),('threads',C.c_uint32),('version',C.c_uint32),
        ('allocate_cbk',C.c_void_p),('free_cbk',C.c_void_p),('flags',C.c_uint32))]

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--build',required=True)
    args=ap.parse_args();build=Path(args.build).resolve()
    driver=build/'cifra-test-driver';tester=build/'cifra-hardening-tests'
    checks=[];rng=random.Random(20261005)
    def check(ok,name):
        assert ok,name
        checks.append(name);print('PASS: '+name,flush=True)
    def run(mode,*params):
        p=subprocess.run([str(driver),mode,*[x.hex() if isinstance(x,bytes) else str(x) for x in params]],capture_output=True,text=True)
        if p.returncode:raise RuntimeError(p.stderr)
        return bytes.fromhex(p.stdout.strip())
    for n,out,step in ((0,64,1),(1,1,1),(63,32,17),(64,64,64),(127,64,128),(128,64,128),
                       (129,64,1),(255,32,127),(256,64,128),(2700,64,137)):
        data=rng.randbytes(n)
        check(run('split-blake',data,out,step)==hashlib.blake2b(data,digest_size=out).digest(),
              f'shared BLAKE2b vs hashlib: input={n}, output={out}, chunks={step}')
    for keylen,n,ilen in ((64,0,0),(64,32,0),(64,64,1),(128,65,32),(129,1280,257),(1280,1280,64),(1280,32,127),(64,16320,0)):
        key=rng.randbytes(keylen);info=rng.randbytes(ilen)
        check(run('hkdf',key,info,n)==expand(key,info,n),f'HKDF RFC5869 recurrence vs independent HMAC-BLAKE2b: key={keylen}, L={n}, info={ilen}')
    for keylen,n in ((63,32),(64,16321)):
        p=subprocess.run([str(driver),'hkdf',bytes(keylen).hex(),'','%d'%n],capture_output=True)
        check(p.returncode!=0 and not p.stdout,f'HKDF rejects key={keylen}, L={n}')
    kdk=rng.randbytes(1280);context=rng.randbytes(80)
    result=run('partition',kdk,context)
    di=b'RXC/DEK/v15'+struct.pack('<Q',len(context))+context
    mi=b'RXC/AUTHKEY/v15'+struct.pack('<Q',len(context))+context
    ai=b'RXC/AEADKEY/v15'+struct.pack('<Q',len(context))+context
    check(result==expand(kdk,di,1280)+expand(kdk,mi,32)+expand(kdk,ai,32),
          'separate DEK, MAC and AEAD labels, context framing and all output bytes')
    changed=bytearray(context);changed[-1]^=1
    check(run('partition',kdk,bytes(changed))!=result,'context bound into both HKDF keys')
    libname=C.util.find_library('argon2')
    if not libname:
        raise SystemExit('Teste independente requer libargon2 no sistema.')
    lib=C.CDLL(libname);lib.argon2_ctx.argtypes=[C.POINTER(Context),C.c_int]
    for secret_len in (32,64,129,1280):
        data=rng.randbytes(133);salt=b'RXC/test-only/salt';secret=rng.randbytes(secret_len)
        hashed=hashlib.blake2b(data).digest()
        out=C.create_string_buffer(32);pwd=C.create_string_buffer(hashed);s=C.create_string_buffer(salt);q=C.create_string_buffer(secret)
        ptr=lambda x:C.cast(x,C.c_void_p).value
        ctx=Context(ptr(out),32,ptr(pwd),len(hashed),ptr(s),len(salt),ptr(q),len(secret),None,0,4,65536,4,4,0x13,None,None,0)
        check(lib.argon2_ctx(C.byref(ctx),2)==0 and run('split-argon',data,salt,secret,65536)==out.raw,
              f'Argon2id shared secret vs independent libargon2: secret={secret_len}')
    for mode in ('array-exception','kdk-a','kdk-b','kdk-error','split-mask'):
        p=subprocess.run([str(tester),mode],capture_output=True,text=True)
        check(p.returncode==0,mode+': '+p.stderr.strip())
    assembly=subprocess.check_output(['objdump','-d',str(build/'src/split_consume.o')],text=True)
    (build/'split-consume.disassembly.txt').write_text(assembly)
    check(all(x in assembly for x in ('<rx_split_add64>','<rx_split_xor>','<rx_split_schedule>')),
          'all three share consumption kernels present in compiled object')
    check(not re.search(r'\b(callq?|pushq?|popq?)\b|%[re](?:sp|bp)',assembly),
          'compiled share consumption kernels have no stack access or calls')
    check(assembly.count('endbr64')==3,'control-flow landing instruction on every shared-key kernel')
    (build/'partition.json').write_text(json.dumps({'version':'v0.17','checks':checks,'hkdf_hash':'HMAC-BLAKE2b-512','scope':'finite vectors and actual compiled kernels, not a security proof'},indent=2)+'\n')
    print(f'PASS: {len(checks)} new checks',flush=True)

if __name__=='__main__':main()
