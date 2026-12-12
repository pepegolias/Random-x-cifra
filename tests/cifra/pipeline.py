#!/usr/bin/env python3
"""Real current-format, offline file roundtrip. Requires a qualified test host.

Use a dedicated, already provisioned TPM/keyring. This test reserves the
host salt counter when sealing. It never provisions keys or turns guards off.
"""
import argparse
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile

from rxcifr15_fixture import FORMAT, HEADER, TRAILER


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="build-cifra/randomx-cifra", type=Path)
    ap.add_argument("--report", type=Path)
    args = ap.parse_args()
    binary = args.binary.resolve()
    checks = []

    def check(ok, label):
        if not ok:
            raise AssertionError(label)
        checks.append(label)
        print("PASS: " + label, flush=True)

    with tempfile.TemporaryDirectory(prefix="rxc15-pipeline-") as tmp:
        work = Path(tmp)

        def cli(*argv, ok=True):
            p = subprocess.run([binary, *argv], cwd=work, capture_output=True,
                               text=True, timeout=1800)
            if (p.returncode == 0) != ok:
                raise RuntimeError(f"{argv[0]} retornou {p.returncode}: {p.stderr.strip()}")
            return p

        cli("--security-check")
        plain = b"RXCIFR15 finite fixture" * 47 + b"\x00"
        key, salt, central = os.urandom(1280), os.urandom(1280), os.urandom(1024)
        for name, value in (("plain", plain), ("key", key), ("salt", salt), ("central", central)):
            fd = os.open(work/name, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(value)
        cli("iv-derive", "--central-iv", "central", "--day", "2026-10-05",
            "--group", "1", "--user", "7", "--out", "user.iv")
        p = cli("seal", "--in", "plain", "--out", "secret.rxc", "--key", "key",
                "--target-out", "target", "--iv-user", "user.iv",
                "--iv-state", "journal", "--salt", "salt")
        blob = (work/"secret.rxc").read_bytes()
        target = (work/"target").read_bytes()
        iv = (work/"user.iv").read_bytes()
        check(len(iv)==1044 and iv[:8]==b"RXIV0015", "current three-level IV assignment")
        check(blob[:8]==FORMAT and struct.unpack_from("<3I", blob, 8)==(15,1048576,4),
              "RXCIFR15 version and fixed production costs")
        check(struct.unpack_from("<4I",blob,1352)==(20261005,1,7,0)
              and blob[1368:2392]==iv[20:], "header context and effective IV at sequence zero")
        check(len(blob)==HEADER+len(plain)+TRAILER, "canonical header, payload and both tags")
        check(len(target)==1280 and target not in blob and target.hex() not in p.stdout+p.stderr
              and key not in blob and salt not in blob and central not in blob,
              "external target and secrets are not serialized as plaintext")
        cli("info", "--in", "secret.rxc")
        cli("unlock", "--in", "secret.rxc", "--out", "decoded", "--key", "key",
            "--target", "target", "--portable")
        check((work/"decoded").read_bytes()==plain, "native seal and portable unlock agree")
        check(all(stat.S_IMODE((work/n).stat().st_mode)==0o600
                  for n in ("secret.rxc","target","user.iv","journal","decoded")),
              "private output modes")
        for label, offset in (("wrapped salt",32),("IV",1368),("ciphertext",HEADER),
                              ("Argon2id tag",len(blob)-48),("GCM tag",len(blob)-1)):
            tampered = bytearray(blob); tampered[offset] ^= 1
            (work/"bad.rxc").write_bytes(tampered)
            cli("unlock","--in","bad.rxc","--out","bad.out","--key","key","--target","target",ok=False)
            check(not (work/"bad.out").exists(), f"tampered {label} never publishes plaintext")
    if args.report:
        args.report.write_text(json.dumps({"format": FORMAT.decode(),"checks":checks},indent=2)+"\n")


if __name__ == "__main__":
    main()
