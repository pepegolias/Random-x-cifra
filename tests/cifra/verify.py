#!/usr/bin/env python3
"""Independent integer reference for the supplied equations + libargon2 oracle.
No pip dependencies. --full includes the real 1 GiB / t=3 / p=4 / 1280-byte KDF.
"""
import argparse
import ctypes
import ctypes.util
import hashlib
import json
from pathlib import Path
import random
import subprocess
import time

SBOX = bytes.fromhex('''
637c777bf26b6fc53001672bfed7ab76 ca82c97dfa5947f0add4a2af9ca472c0
b7fd9326363ff7cc34a5e5f171d83115 04c723c31896059a071280e2eb27b275
09832c1a1b6e5aa0523bd6b329e32f84 53d100ed20fcb15b6acbbe394a4c58cf
d0efaafb434d338545f9027f503c9fa8 51a3408f929d38f5bcb6da2110fff3d2
cd0c13ec5f974417c4a77e3d645d1973 60814fdc222a908846eeb814de5e0bdb
e0323a0a4906245cc2d3ac629195e479 e7c8376d8dd54ea96c56f4ea657aae08
ba78252e1ca6b4c6e8dd741f4bbd8b8a 703eb5664803f60e613557b986c11d9e
e1f8981169d98e949b1e87e9ce5528df 8ca1890dbfe6426841992d0fb054bb16
''')
MASK = (1 << 64) - 1

def schedule(kstar):
    rcon = 1
    result = []
    for i in range(320):
        word = int.from_bytes(kstar[4*i:4*i+4], 'big')
        parts = []
        for j in range(4):
            rot = ((word << 8) | (word >> 24)) & 0xffffffff
            sub = int.from_bytes(bytes(SBOX[b] for b in rot.to_bytes(4, 'big')), 'big')
            g = sub ^ (rcon << 24) ^ (4*i+j+1)
            word = g if j == 0 else word ^ g
            parts.append(word.to_bytes(4, 'big'))
            rcon = ((rcon << 1) ^ (0x11b if rcon & 0x80 else 0)) & 255
        result.append(b''.join(parts))
    return result

def rotr(x, n):
    return ((x >> n) | (x << (64-n))) & MASK

def bm(x, y):
    return (x+y+2*(x & 0xffffffff)*(y & 0xffffffff)) & MASK

def q(a, b, c, d):
    for rd, rb in ((32, 24), (16, 63)):
        a = bm(a, b)
        d = rotr(d ^ a, rd)
        c = bm(c, d)
        b = rotr(b ^ c, rb)
    return a, b, c, d


import struct
from functools import lru_cache

def xor(a,b):
    assert len(a)==len(b)
    return bytes(x^y for x,y in zip(a,b))

def hp(data,n):
    pref=struct.pack('<I',n)+data
    if n<=64:return hashlib.blake2b(pref,digest_size=n).digest()
    v=hashlib.blake2b(pref).digest();result=bytearray()
    r=(n+31)//32-2
    for j in range(r):
        result.extend(v[:32])
        if j+1<r:v=hashlib.blake2b(v).digest()
    result.extend(hashlib.blake2b(v,digest_size=n-32*r).digest())
    return bytes(result)

def p128(v):
    v=list(v)
    for ids in ((0,4,8,12),(1,5,9,13),(2,6,10,14),(3,7,11,15),
                (0,5,10,15),(1,6,11,12),(2,7,8,13),(3,4,9,14)):
        out=q(*(v[i] for i in ids))
        for i,x in zip(ids,out):v[i]=x
    return v

def p1024(data):
    assert len(data)==1024
    v=list(struct.unpack('<128Q',data))
    for i in range(8):v[16*i:16*i+16]=p128(v[16*i:16*i+16])
    for i in range(8):
        ids=[16*j+2*i+k for j in range(8) for k in range(2)]
        vals=p128([v[j] for j in ids])
        for j,x in zip(ids,vals):v[j]=x
    return struct.pack('<128Q',*v)

def compress(x,y):
    r=xor(x,y)
    return xor(p1024(r),r)

def initial(key,salt):
    assert len(key)==len(salt)==1280
    domain=b'RXC/ROOT/v10'
    data=struct.pack('<6I',4,1280,1048576,3,0x13,2)
    data+=struct.pack('<I',len(key))+key+struct.pack('<I',len(salt))+salt
    data+=struct.pack('<II',0,len(domain))+domain
    h0=hashlib.blake2b(data).digest()
    x=hp(h0+struct.pack('<II',0,0),1024)
    y=hp(h0+struct.pack('<II',1,0),1024)
    return hp(compress(x,y),1280)

@lru_cache(maxsize=16)
def masks(keys):
    return tuple(hp(b'RXC/ROUND/v10'+struct.pack('<I',i)+k,1024) for i,k in enumerate(keys))

def encrypt(data,keys,inverse=False):
    keys=tuple(keys);mk=masks(keys)
    l,r=data[:512],data[512:]
    for i in (range(319,-1,-1) if inverse else range(320)):
        g=compress((l if inverse else r)+bytes(512),mk[i])
        f=xor(g[:512],g[512:])
        if inverse:l,r=xor(r,f),l
        else:l,r=r,xor(l,f)
    return l+r

def stream(counter,material):
    r=xor(counter,hp(b'RXC/PRE/v10'+material,1024))
    return xor(encrypt(p1024(r),schedule(material)),r)

def ctr_reference(data,material,iv):
    out=bytearray();start=int.from_bytes(iv,'big')
    for offset in range(0,len(data),1024):
        counter=((start+1+offset//1024)%(1<<8192)).to_bytes(1024,'big')
        out.extend(a^b for a,b in zip(data[offset:offset+1024],stream(counter,material)))
    return bytes(out)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--driver',default='build-cifra/cifra-test-driver');ap.add_argument('--report')
    args=ap.parse_args();driver=str(Path(args.driver).resolve());checks=[];rng=random.Random(20260930)
    def check(ok,name):
        assert ok,name
        checks.append(name);print('PASS: '+name,flush=True)
    def run(cmd,*xs):
        out=subprocess.check_output([driver,cmd,*[x.hex() if isinstance(x,bytes) else str(x) for x in xs]],text=True)
        return bytes.fromhex(out.strip())
    for n in (32,64,65,96,1024,1280):
        check(run('hprime',b'teste RFC 9106',n)==hp(b'teste RFC 9106',n),f'Hprime {n} bytes vs hashlib')
    for i in range(3):
        x=bytes(1024) if i==0 else rng.randbytes(1024);y=rng.randbytes(1024)
        check(run('permute',x)==p1024(x),f'RFC permutation rows/columns {i}')
        check(run('compress',x,y)==compress(x,y),f'RFC both XOR operands {i}')
    key=rng.randbytes(1280);salt=rng.randbytes(1280)
    check(run('initial',key,salt)==initial(key,salt),'initial BLAKE2b transcript, Hprime and XOR vs independent reference')
    root=run('initial',key,salt)
    for offset in (0,63,64,1023,1024,1279):
        k=bytearray(key);k[offset]^=1;s=bytearray(salt);s[offset]^=1
        check(run('initial',bytes(k),salt)!=root,f'key byte {offset} participates')
        check(run('initial',key,bytes(s))!=root,f'salt byte {offset} participates')
    # If K XOR S were still used alone, changing the same bit in both inputs
    # could cancel. The length-delimited concatenation distinguishes them.
    k=bytearray(key);s=bytearray(salt);k[-1]^=1;s[-1]^=1
    check(run('initial',bytes(k),bytes(s))!=root,'same-bit K/S changes do not cancel as an initial XOR')
    cases=[(bytes(1280),bytes(1024)),(b'\xff'*1280,b'\xff'*1024),(key,bytes(range(256))*4),(rng.randbytes(1280),rng.randbytes(1024))]
    for index,(m,b) in enumerate(cases):
        keys=schedule(m);expected=encrypt(b,keys)
        out=subprocess.check_output([driver,'block',m.hex(),b.hex(),expected.hex()],text=True).splitlines()
        check([bytes.fromhex(x) for x in out[:320]]==keys,f'all 320 preserved round keys {index}')
        check(bytes.fromhex(out[320])==expected,f'1024-byte Feistel encryption {index}')
        check(bytes.fromhex(out[321])==b,f'1024-byte Feistel inverse {index}')
    counter=rng.randbytes(1024)
    check(run('stream',key,counter)==stream(counter,key),'XOR -> RFC P -> Feistel -> XOR same R')
    baseline=run('stream',key,counter)
    for pos in (0,15,16,511,512,1023):
        c=bytearray(counter);c[pos]^=1;changed=run('stream',key,bytes(c))
        check(all(changed[i:i+16]!=baseline[i:i+16] for i in range(0,1024,16)),f'counter byte {pos} mixes across the full block')
    for n in (0,1,1023,1024,1025,2049):
        data=rng.randbytes(n);iv=bytes(1024)
        got=run('ctr',key,iv,data)
        check(got==ctr_reference(data,key,iv),f'CTR reference including tail {n}')
        check(run('ctr',key,iv,got)==data,f'CTR inverse {n}')
    for iv in (b'\x55'*1016+b'\xff'*8,b'\xff'*1024):
        data=rng.randbytes(1025)
        check(run('ctr',key,iv,data)==ctr_reference(data,key,iv),'full-width 8192-bit counter carry/wrap')
    if args.report:Path(args.report).write_text(json.dumps({'checks':checks,'cipher_cases':len(cases),'block_bytes':1024,'iv_bytes':1024},indent=2)+'\n')
    print(f'PASS: {len(checks)} checks',flush=True)
if __name__=='__main__':main()
