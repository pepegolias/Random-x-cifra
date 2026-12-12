"""Structural, unauthenticated RXCIFR15 fixture; no production secrets."""
import struct

FORMAT = b"RXCIFR15"
HEADER = 2560
TRAILER = 48
MEMLOCK_BUDGET = 2 * 1024**3


def assignment(iv=bytes(1024)):
    return b"RXIV0015" + struct.pack("<III", 20261005, 1, 7) + iv


def envelope():
    policy = b"RXCPOL15" + struct.pack(
        "<Q12I", 1, 15, 5, 0x13, 1048576, 4, 4,
        262144, 4, 4, 16, 1024, 0
    ) + bytes(64)
    wire = (FORMAT + struct.pack("<4IQ", 15, 1048576, 4, 4, 0)
            + bytes(1288 + 32) + struct.pack("<4I", 20261005, 1, 7, 0)
            + bytes(1024) + policy + bytes(40 + TRAILER))
    assert len(wire) == HEADER + TRAILER
    return wire
