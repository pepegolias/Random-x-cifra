"""Independent serialization and Feistel composition; system libargon2 oracle.
RandomX masks use the compiled VM (not a second independent VM implementation).
"""
import struct
import subprocess
from argon_reference import argon

def xor(a,b):
    assert len(a)==len(b)
    return bytes(x^y for x,y in zip(a,b))

def permute(state,mask,inverse=False):
    assert len(state)==1280
    left,right=state[:640],state[640:]
    for i in (range(3,-1,-1) if inverse else range(4)):
        if inverse:
            left,right=xor(right,mask(i,left)),left
        else:
            left,right=right,xor(left,mask(i,right))
    return left+right

def wide_argon(state,domain,context,inverse=False,memory=1048576,passes=3,lanes=4):
    return permute(state,lambda i,r:argon(struct.pack('<IQ',i,len(context))+context+r,
                   domain.encode('ascii'),640,memory=memory,passes=passes,lanes=lanes),inverse)

def wide_randomx(state,context,driver,inverse=False):
    def mask(i,right):
        block=b'RXC/WIDE-RX/v10'+struct.pack('<IQ',i,len(context))+context
        result=bytes.fromhex(subprocess.check_output([driver,'mask',right.hex(),block.hex()],text=True,timeout=600).strip())
        assert len(result)==640
        return result
    return permute(state,mask,inverse)
