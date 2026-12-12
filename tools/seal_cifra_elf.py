#!/usr/bin/env python3
"""Seal the final Linux ELF .text with a BLAKE2b-512 build measurement."""
import argparse
import hashlib
import os
import re
from pathlib import Path
import stat
import subprocess
import tempfile

def run(*command):
    env = dict(os.environ, LC_ALL="C")
    return subprocess.run(command, check=True, text=True, capture_output=True, env=env).stdout

def seal(path, hermetic, sign_key, require_shstk=False):
    if require_shstk:
        props = run("readelf", "-nW", str(path))
        have_property = any("SHSTK" in re.split(r"[,;\s]+", group)
                            for group in re.findall(r"x86 feature:([^;\n]+)", props))
        headers = run("readelf", "-lW", str(path))
        if not have_property or not any(row.split()[:1] == ["GNU_PROPERTY"]
                                        for row in headers.splitlines()):
            raise ValueError("CLI must request SHSTK via PT_GNU_PROPERTY")
    if hermetic:
        program_headers = run("readelf", "-lW", str(path))
        dynamic = run("readelf", "-dW", str(path))
        elf_header = run("readelf", "-h", str(path))
        if any(row.split()[:1] == ["INTERP"] for row in program_headers.splitlines()) or "(NEEDED)" in dynamic:
            raise ValueError("Hermetic binary must not have PT_INTERP or DT_NEEDED")
        if not any(row.split()[:2] == ["Type:", "DYN"] for row in elf_header.splitlines()):
            raise ValueError("Hermetic binary must be an ELF static PIE")
        if "GNU_RELRO" not in program_headers or not any(
                "(BIND_NOW)" in row or (row.split() and row.split()[1:2] in (["(FLAGS)"], ["(FLAGS_1)"]) and "NOW" in row.split())
                for row in dynamic.splitlines()):
            raise ValueError("Hermetic binary must have RELRO and immediate binding")
    with tempfile.TemporaryDirectory(prefix=".rxc-seal-", dir=path.parent) as temp:
        temp = Path(temp)
        before, digest, staged, after, readback = (temp / x for x in ("text", "hash", "executable", "after", "readback"))
        run("objcopy", "--dump-section", f".text={before}", str(path), str(temp/"unused"))
        code = before.read_bytes()
        if not 0 < len(code) <= 64*1024*1024:
            raise ValueError("Unexpected ELF .text size")
        measurement = hashlib.blake2b(code).digest()
        if sign_key:
            raw = temp/"measurement"
            sig = temp/"signature"
            public = temp/"public"
            raw.write_bytes(measurement)
            run("openssl", "pkey", "-in", str(sign_key), "-pubout", "-outform", "DER", "-out", str(public))
            encoded = public.read_bytes()
            prefix = bytes.fromhex("302a300506032b6570032100")
            if len(encoded) != len(prefix)+32 or not encoded.startswith(prefix):
                raise ValueError("The signing key must be Ed25519")
            run("openssl", "pkeyutl", "-sign", "-inkey", str(sign_key), "-rawin", "-in", str(raw), "-out", str(sig))
            signature = sig.read_bytes()
            if len(signature) != 64:
                raise ValueError("Invalid Ed25519 signature size")
            run("openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(public),
                "-rawin", "-in", str(raw), "-sigfile", str(sig))
            digest.write_bytes(measurement+encoded[len(prefix):]+signature)
        else:
            digest.write_bytes(measurement+bytes(96))
        run("objcopy", "--update-section", f".rxc_integrity={digest}", str(path), str(staged))
        run("objcopy", "--dump-section", f".text={after}", "--dump-section", f".rxc_integrity={readback}", str(staged), str(temp/"verify"))
        if after.read_bytes() != code or readback.read_bytes() != digest.read_bytes():
            raise ValueError("ELF section verification failed")
        staged.chmod(stat.S_IMODE(path.stat().st_mode))
        os.replace(staged, path)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--hermetic", action="store_true")
    parser.add_argument("--sign-key", type=Path)
    parser.add_argument("--require-shstk", action="store_true")
    args = parser.parse_args()
    try:
        seal(args.elf.resolve(strict=True), args.hermetic, args.sign_key, args.require_shstk)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"ELF seal failed: {getattr(error, 'stderr', '') or error}\n")
