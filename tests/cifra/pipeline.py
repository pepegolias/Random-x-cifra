#!/usr/bin/env python3
"""Real RXCIFR17 CLI acceptance. Requires a qualified host and live services."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def check_envelope(blob, plain_length):
    # Independent wire expectations, not values imported from the writer.
    if len(blob) < 2560 + 32 or blob[:8] != b"RXCIFR17":
        raise ValueError("expected RXCIFR17 with a 2560-byte header and 32-byte tag")
    version, memory, passes, lanes = struct.unpack_from("<IIII", blob, 8)
    if (version, memory, passes) != (17, 1048576, 4) or not 4 <= lanes <= 64:
        raise ValueError("unexpected RXCIFR17 KDF profile")
    padded_length = 1024 * ((plain_length + 8) // 1024 + 1)
    if struct.unpack_from("<Q", blob, 24)[0] != (1 << 63) | padded_length:
        raise ValueError("incorrect padded length or unexpected KDF profile flag")
    if len(blob) != 2560 + padded_length + 32:
        raise ValueError("incorrect envelope length")
    if struct.unpack_from("<IIII", blob, 1352) != (20261213, 1, 7, 0):
        raise ValueError("unexpected IV assignment context/sequence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="build-cifra/randomx-cifra")
    parser.add_argument("--ramfs", required=True, type=Path,
                        help="private RAMFS owned by the executing account (not tmpfs)")
    args = parser.parse_args()
    binary = Path(args.binary).resolve()
    ramfs = args.ramfs.resolve(strict=True)
    if subprocess.check_output(["stat", "-f", "-c", "%T", ramfs], text=True).strip() != "ramfs":
        parser.error("--ramfs must point to an existing ramfs")
    if ramfs.stat().st_uid != os.getuid() or ramfs.stat().st_mode & 0o077:
        parser.error("--ramfs must be private and owned by the executing account")

    with tempfile.TemporaryDirectory(prefix="rxc17-", dir=ramfs) as tmp:
        root = Path(tmp)

        def cli(*opts):
            p = subprocess.run([binary, *opts], cwd=root, capture_output=True, text=True,
                               timeout=1800, check=False)
            if p.returncode:
                raise RuntimeError(f"{opts[0]} failed ({p.returncode}): {p.stderr.strip()}")
            return p.stdout

        plain = bytes(range(256)) * 8 + b"RXCIFR17\0\xff"
        for name, data in [("plain", plain), ("chosen", os.urandom(1280)),
                           ("central", os.urandom(1024)), ("salt", os.urandom(1280))]:
            fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        cli("keygen", "--in", "chosen", "--out", "key")
        cli("iv-derive", "--central-iv", "central", "--day", "2026-12-13",
            "--group", "1", "--user", "7", "--out", "iv")
        cli("seal", "--in", "plain", "--out", "file.rxc", "--key", "key",
            "--target-out", "target", "--iv-user", "iv", "--iv-state", "journal",
            "--salt", "salt")
        blob = (root / "file.rxc").read_bytes()
        check_envelope(blob, len(plain))
        target = (root / "target").read_bytes()
        if len(target) != 1280 or target in blob:
            raise RuntimeError("target must remain separate from the envelope")
        info = cli("info", "--in", "file.rxc")
        if "Formato: RXCIFR17" not in info or "ChaCha20 + HMAC-SHA512/256" not in info:
            raise RuntimeError("info does not match the written envelope")
        cli("unlock", "--in", "file.rxc", "--out", "opened", "--key", "key", "--target", "target")
        if (root / "opened").read_bytes() != plain:
            raise RuntimeError("plaintext differs after removing padding")
        for name in ("key", "target", "opened"):
            if (root / name).stat().st_mode & 0o777 != 0o600:
                raise RuntimeError(f"wrong mode for {name}")
    print("PASS: real RXCIFR17 seal -> unlock, header, padding and file permissions")


if __name__ == "__main__":
    main()
