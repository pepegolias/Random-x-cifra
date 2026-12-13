#!/usr/bin/env python3
"""Reject altered executable code or altered measurement before CLI dispatch."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile

def call(*args):
    return subprocess.run(list(map(str, args)), capture_output=True, check=False)

def assert_ok(result):
    if result.returncode:
        raise AssertionError(result.stderr.decode(errors="replace"))

def run(binary, directory):
    assert_ok(call(binary, "--version"))
    text, stamp, ignored = (directory/name for name in ("text","stamp","ignored"))
    assert_ok(call("objcopy","--dump-section",f".text={text}","--dump-section",f".rxc_integrity={stamp}",binary,ignored))
    original = text.read_bytes()
    measured = stamp.read_bytes()
    assert len(measured)==160 and measured[:64]==hashlib.blake2b(original).digest()
    for section, path, raw in ((".text",text,original),(".rxc_integrity",stamp,measured)):
        bad = bytearray(raw)
        bad[-1 if section==".text" else 0] ^= 1
        path.write_bytes(bad)
        modified = directory/"altered"
        assert_ok(call("objcopy","--update-section", f"{section}={path}",binary,modified))
        observed = call(modified, "--version")
        assert observed.returncode==74 and b"integridade do executavel" in observed.stderr, observed
    print("PASS build integrity measurement and both modified executables rejected")

if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary",type=Path)
    parser.add_argument("--signed-fixture",action="store_true")
    parser.add_argument("--sealer",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rxc-integrity-test-") as tmp:
        dst=Path(tmp)
        binary=args.binary.resolve(strict=True)
        if not args.signed_fixture:
            run(binary,dst)
        else:
            original=dst/"fixture"
            shutil.copy2(binary,original)
            private=dst/"test-key.pem"
            assert_ok(call("openssl","genpkey","-algorithm","ED25519","-out",private))
            assert_ok(call(sys.executable,args.sealer,"--hermetic",original))
            assert call(original).returncode==74, "unsigned executable accepted in mandatory-signature build"
            assert_ok(call(sys.executable,args.sealer,"--hermetic","--sign-key",private,original))
            run(original,dst)
            readback,copy=dst/"signed-stamp",dst/"copy"
            assert_ok(call("objcopy","--dump-section",f".rxc_integrity={readback}",original,copy))
            field=bytearray(readback.read_bytes())
            field[-1]^=1
            readback.write_bytes(field)
            assert_ok(call("objcopy","--update-section",f".rxc_integrity={readback}",original,copy))
            assert call(copy).returncode==74, "modified signature accepted"
            print("PASS static-PIE fixture: valid Ed25519 signature required and verified")
