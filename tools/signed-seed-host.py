#!/usr/bin/env python3
"""Sign one seed on the host side of a deployment-owned VM relay.

The supervisor must bind this invocation to the live hypervisor-issued
VMGenID and hand in a connected stream fd from its authenticated relay.
No network listener and no automatic configuration are provided.
"""
import argparse
import os
import secrets
import socket
import stat
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REQUEST = b"RXSREQ01"
RESPONSE = b"RXSRSP01"
ZERO = bytes(16)
ONES = bytes([255]) * 16


def signing_key(path):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid())
                or st.st_mode & 0o077 or not 0 < st.st_size <= 4096):
            raise ValueError("untrusted private-key file")
        raw = f.read(4097)
    if len(raw) != st.st_size:
        raise ValueError("private-key file changed")
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("expected an Ed25519 private key")
    return key


def serve(connection, key, generation):
    request = bytearray()
    while len(request) < 56:
        part = connection.recv(56 - len(request))
        if not part:
            raise ValueError("short request")
        request.extend(part)
    if (request[:8] != REQUEST or request[8:24] != generation
            or request[24:] == bytes(32)):
        raise ValueError("invalid challenge or non-current generation")
    # This process is outside the guest's snapshot domain.
    seed = secrets.token_bytes(32)
    if seed in (bytes(32), bytes([255]) * 32):
        raise ValueError("reserved seed")
    transcript = RESPONSE + bytes(request[8:]) + seed
    connection.sendall(transcript + key.sign(transcript))
    connection.shutdown(socket.SHUT_WR)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fd", required=True, type=int, help="connected stream fd from trusted relay")
    p.add_argument("--key", required=True, type=Path, help="host-only Ed25519 PEM private key")
    p.add_argument("--generation", required=True, help="current 16-byte VMGenID in 32 hex characters")
    args = p.parse_args()
    try:
        generation = bytes.fromhex(args.generation)
        if len(args.generation) != 32 or len(generation) != 16 or generation in (ZERO, ONES):
            raise ValueError("invalid generation")
        key = signing_key(args.key)
        with socket.socket(fileno=args.fd) as connection:
            connection.settimeout(2)
            serve(connection, key, generation)
    except (ValueError, OSError):
        print("Signed seed not produced", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
