#!/usr/bin/env python3
"""Smoke check for RXCIFR15; verifies fail-closed behavior, not hardware certification."""
import argparse
import hashlib
import json
from pathlib import Path
import resource
import subprocess
import tempfile

from rxcifr15_fixture import assignment, envelope


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", required=True, type=Path)
    args = ap.parse_args()
    build = args.build.resolve()
    binary = build / "randomx-cifra"
    checks, skips = [], []

    def check(ok, name):
        if not ok:
            raise AssertionError(name)
        checks.append(name)
        print("PASS: " + name, flush=True)

    def cli(*argv, limited=False):
        def limit():
            resource.setrlimit(resource.RLIMIT_MEMLOCK, (0, 0))
        return subprocess.run([binary, *map(str, argv)], capture_output=True, text=True,
                              timeout=20, preexec_fn=limit if limited else None)

    v, h = cli("--version"), cli("--help")
    check(v.returncode == h.returncode == 0 and "v0.17" in v.stdout
          and "RXCIFR15" in v.stdout and v.stdout.strip() == h.stdout.splitlines()[0]
          and "--cover-wav" in h.stdout, "current version, format and WAV option agree")
    with tempfile.TemporaryDirectory(prefix="rxc15-smoke-") as tmp:
        root = Path(tmp)
        for name, value in {"key": bytes(range(256)) * 5, "token": assignment(),
                            "plain": b"synthetic", "target": bytes(1280),
                            "salt": bytes(1280), "valid.rxc": envelope(),
                            "legacy.rxc": b"RXCIFR10" + envelope()[8:]}.items():
            (root / name).write_bytes(value)
        p = cli("info", "--in", root / "valid.rxc")
        if p.returncode and "mlockall" in p.stderr:
            skips.append("metadata on this host: mlockall denied")
        else:
            check(p.returncode == 0 and "RXCIFR15" in p.stdout
                  and "v0.17" in p.stdout and "nao autenticados" in p.stdout,
                  "RXCIFR15 metadata parsing does not claim authentication")
            check(cli("info", "--in", root / "legacy.rxc").returncode != 0,
                  "legacy format is refused")
            newkey = root / "newkey"
            k = cli("keygen", "--in", root / "key", "--out", newkey)
            # A missing DMA observer also prevents key generation before any data is read.
            if k.returncode and ("DMA" in k.stderr or "IOMMU" in k.stderr):
                check(not newkey.exists(), "unqualified DMA environment publishes no key")
                skips.append("successful keygen: DMA observer unavailable")
            else:
                check(k.returncode == 0 and newkey.read_bytes() == (root/"key").read_bytes()
                      and newkey.stat().st_mode & 0o777 == 0o600,
                      "local key generation is byte-exact and private")
        check(cli("--security-check", limited=True).returncode != 0, "production refuses zero MEMLOCK")
        out, target, journal = (root / x for x in ("out.rxc", "new-target", "journal"))
        p = cli("seal", "--in", root/"plain", "--out", out, "--key", root/"key",
                "--target-out", target, "--iv-user", root/"token", "--iv-state", journal,
                "--salt", root/"salt", limited=True)
        check(p.returncode != 0 and not any(x.exists() for x in (out,target,journal)),
              "failed seal publishes no ciphertext, target or IV journal")
        opened = root/"opened"
        p = cli("unlock", "--in", root/"valid.rxc", "--out", opened,
                "--key", root/"key", "--target", root/"target", limited=True)
        check(p.returncode != 0 and not opened.exists(), "failed unlock publishes no plaintext")
    symbols = subprocess.check_output(["nm", binary], text=True)
    check("__stack_chk_fail" in symbols, "stack protector present")
    for note in skips:
        print("SKIP:", note, flush=True)
    (build/"release-smoke.json").write_text(json.dumps({
        "format": "RXCIFR15", "checks": checks, "skips": skips,
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "production_roundtrip": "not part of smoke check",
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
