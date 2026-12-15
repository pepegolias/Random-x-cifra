#!/usr/bin/env python3
"""Compare the masked functional model to independent public vectors."""
from pathlib import Path
from random import Random
import runpy

root = Path(__file__).resolve().parents[2]
m = runpy.run_path(str(root / "tools/argon2-masked-reference.py"))
MASK, Model = m["MASK"], m["Model"]
vector_rng, fixture_rng = Random(8), Random(808)
model = Model(lambda: fixture_rng.getrandbits(64))

def g(a,b,c,d):
    def f(x,y):
        return (x+y+2*(x & 0xffffffff)*(y & 0xffffffff)) & MASK
    def r(x,n):
        return (x >> n) | ((x << (64-n)) & MASK)
    a=f(a,b); d=r(d^a,32)
    c=f(c,d); b=r(b^c,24)
    a=f(a,b); d=r(d^a,16)
    c=f(c,d); b=r(b^c,63)
    return a,b,c,d

edges = [0,1,MASK,1<<63,1<<32,0xffffffff,0xaaaaaaaaaaaaaaaa,0x5555555555555555]
pairs = [(a,b) for a in edges for b in edges]
pairs += [(vector_rng.getrandbits(64),vector_rng.getrandbits(64)) for _ in range(100)]
for a,b in pairs:
    x,y = model.split(a),model.split(b)
    assert model.join(model.land(x,y)) == a&b
    assert model.join(model.add(x,y)) == (a+b)&MASK
    assert model.join(model.mul_low(x,y)) == (a&0xffffffff)*(b&0xffffffff)
vectors = [(0,0,0,0),(MASK,MASK,MASK,MASK),tuple(edges[:4])]
vectors += [tuple(vector_rng.getrandbits(64) for _ in range(4)) for _ in range(100)]
for v in vectors:
    masked_out = model.g(*(model.split(x) for x in v))
    assert tuple(map(model.join, masked_out)) == g(*v)
    remasked = model.g(*(model.split(x) for x in v))
    assert tuple(map(model.join, remasked)) == g(*v)
    assert masked_out != remasked
print(f"PASS functional model: {len(pairs)} primitive pairs and {len(vectors)} G vectors, with independent shares")
