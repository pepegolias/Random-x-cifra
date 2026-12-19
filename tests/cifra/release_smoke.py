#!/usr/bin/env python3
"""Host-independent CLI release smoke; real seal/unlock is qualified-test."""
import argparse
from pathlib import Path
import subprocess


def run(binary, option):
    return subprocess.check_output([binary, option], text=True, timeout=15)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build", required=True, type=Path)
    a = ap.parse_args()
    binary = a.build.resolve() / "randomx-cifra"
    version = run(binary, "--version")
    help_text = run(binary, "--help")
    if "RXCIFR19" not in version or "cifra v0.19" not in version:
        raise SystemExit("FAIL: incorrect shipping CLI version/format")
    for label in ("RandomX-Cifra | cifra v0.19", "Novos arquivos: RXCIFR19", "ChaCha20 + HMAC-SHA-512/256",
                  "RXCIFR15 (AES-256-GCM)"):
        if label not in help_text:
            raise SystemExit(f"FAIL: missing help entry {label}")
    if "__stack_chk_fail" not in subprocess.check_output(["nm", str(binary)], text=True):
        raise SystemExit("FAIL: stack protector missing from CLI")
    print("PASS: release CLI version, format help and stack protector")


if __name__ == "__main__":
    main()
