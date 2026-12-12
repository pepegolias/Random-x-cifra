#!/usr/bin/env python3
"""Three-share functional model of BlaMka G. Public tests only; not hardened code."""
from secrets import randbits

MASK = (1 << 64) - 1
LOW = (1 << 32) - 1

class Model:
    def __init__(self, random_word=lambda: randbits(64)):
        self.random_word = random_word

    def split(self, x):
        a, b = self.random_word(), self.random_word()
        return a, b, (x & MASK) ^ a ^ b

    @staticmethod
    def join(x):
        return x[0] ^ x[1] ^ x[2]

    @staticmethod
    def xor(a, b):
        return tuple(x ^ y for x, y in zip(a, b))

    @staticmethod
    def shift(a, n):
        return tuple((x << n) & MASK for x in a)

    @staticmethod
    def ror(a, n):
        return tuple((x >> n) | ((x << (64-n)) & MASK) for x in a)

    def land(self, a, b):
        # Pairwise randomized products; every pair and every gate uses a new word.
        z = [a[i] & b[i] for i in range(3)]
        for i in range(3):
            for j in range(i+1, 3):
                r = self.random_word()
                z[i] ^= r
                z[j] ^= r ^ (a[i] & b[j]) ^ (a[j] & b[i])
        return tuple(z)

    def add(self, a, b):
        original = p = self.xor(a, b)
        g = self.land(a, b)
        for n in (1, 2, 4, 8, 16, 32):
            g = self.xor(g, self.land(p, self.shift(g, n)))
            p = self.land(p, self.shift(p, n))
        return self.xor(original, self.shift(g, 1))

    def mul_low(self, a, b):
        a = tuple(x & LOW for x in a)
        result = self.split(0)
        for bit in range(32):
            selector = tuple(-((x >> bit) & 1) & MASK for x in b)
            part = self.shift(self.land(a, selector), bit)
            result = self.add(result, part)
        return result

    def blamka(self, a, b):
        return self.add(self.add(a, b), self.shift(self.mul_low(a, b), 1))

    def g(self, a, b, c, d):
        a = self.blamka(a, b); d = self.ror(self.xor(d, a), 32)
        c = self.blamka(c, d); b = self.ror(self.xor(b, c), 24)
        a = self.blamka(a, b); d = self.ror(self.xor(d, a), 16)
        c = self.blamka(c, d); b = self.ror(self.xor(b, c), 63)
        return a, b, c, d
