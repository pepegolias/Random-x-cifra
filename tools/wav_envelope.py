"""Experimental WAV envelope for RXCIFR15 files. No network or plaintext."""
import argparse
import hashlib
import hmac
from itertools import islice
import math
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

BLOCK = 512
MAX_WAV = 64 << 20
MIN_RXC = 2560 + 48
MAX_RXC = (64 << 20) + MIN_RXC
DOMAIN = b"RandomX-Cifra/WAV-28/v1"
NONCE_BYTES = 12
HEADER_BYTES = NONCE_BYTES + 4 + 16
CLEAR_PARITY = bytes(i & 254 for i in range(256))


def wav_profile(data):
    # Deliberately only canonical RIFF PCM: no ambiguous chunks or RF64.
    if not 44 <= len(data) <= MAX_WAV or data[:4] != b"RIFF" or data[8:16] != b"WAVEfmt ":
        raise ValueError("Use WAV PCM canônico de 16 bits.")
    riff, = struct.unpack_from("<I", data, 4)
    fmt, encoding, channels, rate, byte_rate, frame, bits = struct.unpack_from(
        "<IHHIIHH", data, 16
    )
    length, = struct.unpack_from("<I", data, 40)
    if (riff != len(data) - 8 or fmt != 16 or encoding != 1 or
            channels not in (1, 2) or rate < 1 or frame != 2 * channels or
            byte_rate != rate * frame or bits != 16 or data[36:40] != b"data" or
            length != len(data) - 44 or length % frame):
        raise ValueError("Use WAV PCM canônico de 16 bits, mono ou estéreo.")
    fp = hashlib.sha256(DOMAIN)
    fp.update(data[:44])
    for start in range(44, len(data), 65536):
        chunk = bytearray(data[start:start + 65536])
        chunk[::2] = chunk[::2].translate(CLEAR_PARITY)
        fp.update(chunk)
    return channels, fp.digest()


def validate_rxc(data):
    if not MIN_RXC <= len(data) <= MAX_RXC or data[:8] != b"RXCIFR15":
        raise ValueError("Entrada precisa ser um contêiner RXCIFR15.")
    version, memory, passes, lanes, length = struct.unpack_from("<IIIIQ", data, 8)
    if ((version, memory, passes) != (15, 1048576, 4) or
            not 1 <= lanes <= 64 or length != len(data) - MIN_RXC):
        raise ValueError("Cabeçalho RXCIFR15 inconsistente.")


def derive(key, fingerprint):
    if len(key) != 32:
        raise ValueError("Forneça uma chave independente de exatamente 32 bytes.")
    root = Argon2id(salt=fingerprint, length=32, iterations=3,
                    lanes=1, memory_cost=65536).derive(key)
    return tuple(hmac.digest(root, DOMAIN + b"/" + tag, "sha256")
                 for tag in (b"order", b"length", b"body"))


def pairs(wav, channels, order):
    # Ignore the first file block (contains the RIFF header) and final partial
    # block. Pair adjacent occurrences in each (channel, quantized value) bin;
    # pairing and eligibility are invariant under swapping their low bits.
    for start in range(BLOCK, len(wav) - BLOCK + 1, BLOCK):
        pending = {}
        eligible = []
        for pos in range(start, start + BLOCK, 2):
            bucket = (((pos - 44) // 2) % channels, wav[pos] >> 1, wav[pos + 1])
            other = pending.pop(bucket, None)
            if other is None:
                pending[bucket] = pos
            elif (wav[other] ^ wav[pos]) & 1:
                eligible.append((other, pos))
        count = len(eligible)
        if count:
            seed = hmac.digest(order, struct.pack("<Q", start), "sha256")
            offset, step = struct.unpack_from("<QQ", seed)
            step = step % count or 1
            while math.gcd(step, count) != 1:
                step += 1
            for i in range(count):
                yield eligible[(offset + i * step) % count]


def write_bits(wav, positions, data):
    for value in data:
        for shift in range(7, -1, -1):
            pair = next(positions, None)
            if pair is None:
                raise ValueError("WAV sem capacidade para este contêiner.")
            i, j = pair
            if (wav[i] & 1) != ((value >> shift) & 1):
                wav[i], wav[j] = wav[j], wav[i]


def read_bits(wav, positions, count):
    result = bytearray()
    for _ in range(count):
        group = list(islice(positions, 8))
        if len(group) != 8:
            raise InvalidTag
        value = 0
        for i, _ in group:
            value = (value << 1) | (wav[i] & 1)
        result.append(value)
    return bytes(result)


def pack(cover, container, key):
    validate_rxc(container)
    channels, fingerprint = wav_profile(cover)
    order, header_key, body_key = derive(key, fingerprint)
    nonce = os.urandom(NONCE_BYTES)
    aad = DOMAIN + fingerprint
    header = ChaCha20Poly1305(header_key).encrypt(
        nonce, struct.pack("<I", len(container)), aad
    )
    body = ChaCha20Poly1305(body_key).encrypt(nonce, container, aad + header)
    out = bytearray(cover)
    positions = pairs(out, channels, order)
    for part in (nonce, header, body):
        write_bits(out, positions, part)
    return out


def unpack(wav, key):
    channels, fingerprint = wav_profile(wav)
    order, header_key, body_key = derive(key, fingerprint)
    positions = pairs(wav, channels, order)
    prefix = read_bits(wav, positions, HEADER_BYTES)
    nonce = prefix[:NONCE_BYTES]
    header = prefix[NONCE_BYTES:]
    aad = DOMAIN + fingerprint
    size, = struct.unpack("<I", ChaCha20Poly1305(header_key).decrypt(nonce, header, aad))
    # A block affords at most 128 bits. Reject impossible sizes before reading.
    if not MIN_RXC <= size <= min(MAX_RXC, len(wav) // 32 - HEADER_BYTES - 16):
        raise InvalidTag
    body = read_bits(wav, positions, size + 16)
    result = ChaCha20Poly1305(body_key).decrypt(nonce, body, aad + header)
    validate_rxc(result)
    return result


def read_regular(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        meta = os.fstat(source.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > maximum:
            raise ValueError("Entrada não é um arquivo regular dentro do limite.")
        result = source.read(maximum + 1)
        if len(result) != meta.st_size or len(result) > maximum:
            raise ValueError("Tamanho da entrada mudou durante a leitura.")
        return result


def write_new(path, result):
    dest = Path(path)
    fd, temporary = tempfile.mkstemp(prefix=".wav-envelope-", dir=dest.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(result)
            out.flush()
            os.fsync(out.fileno())
        os.link(temporary, dest)
    finally:
        os.unlink(temporary)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("pack", "unpack"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--in", dest="source", required=True)
        cmd.add_argument("--out", required=True)
        cmd.add_argument("--key-fd", type=int, required=True)
        if name == "pack":
            cmd.add_argument("--cover", required=True)
    args = parser.parse_args(argv)
    try:
        if args.key_fd < 3:
            raise ValueError("Use um descritor de chave dedicado (3 ou superior).")
        with os.fdopen(os.dup(args.key_fd), "rb") as source:
            key = source.read(33)
        if args.command == "pack":
            result = pack(read_regular(args.cover, MAX_WAV),
                          read_regular(args.source, MAX_RXC), key)
        else:
            result = unpack(read_regular(args.source, MAX_WAV), key)
        write_new(args.out, result)
    except InvalidTag:
        print("Falha de autenticação do envelope WAV.", file=sys.stderr)
        return 2
    except (ValueError, OSError, UnsupportedAlgorithm) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
