#!/usr/bin/env python3
"""Provision an Ed25519 policy for one reviewed SEV-SNP launch profile."""
import argparse
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time

def run(*args):
    return subprocess.check_output(list(map(str,args)),stderr=subprocess.PIPE)

def fixed(value, n):
    if not re.fullmatch(r"[a-fA-F0-9]{"+str(2*n)+r"}",value):
        raise ValueError(f"expected exactly {n} hex-encoded bytes")
    return bytes.fromhex(value)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for flag in ["ark","ask","vcek","authority-key","binary","out-dir"]:
        p.add_argument("--"+flag,required=True,type=Path)
    for flag in ["ark-sha256","measurement","reported-tcb"]:
        p.add_argument("--"+flag,required=True)
    p.add_argument("--minimum-svn",required=True,type=int)
    p.add_argument("--valid-days",type=int,default=14)
    p.add_argument("--required-platform-mask",type=lambda x:int(x,0),default=0x20)
    a=p.parse_args()
    if a.required_platform_mask & ~0x70:raise ValueError("supported platform mask bits: 4, 5, 6")
    if not 1<=a.valid_days<=90 or not 0<=a.minimum_svn<2**32:raise ValueError("invalid validity period or SVN")
    if hashlib.sha256(a.ark.read_bytes()).digest()!=fixed(a.ark_sha256,32):
        raise ValueError("AMD ARK pin does not match")
    run("openssl","verify","-no-CAfile","-no-CApath","-no-CAstore","-trusted",a.ark,"-untrusted",a.ask,a.vcek)
    subject=run("openssl","x509","-in",a.vcek,"-noout","-subject","-nameopt","RFC2253").decode().strip()
    if not re.search(r"(?:^subject=|,)CN=SEV-VCEK(?:,|$)",subject):
        raise ValueError("AMD VCEK leaf required")
    cert=run("openssl","x509","-in",a.vcek,"-outform","DER")
    public=run("openssl","pkey","-in",a.authority_key,"-pubout","-outform","DER")
    prefix=bytes.fromhex("302a300506032b6570032100")
    if len(public)!=44 or not public.startswith(prefix):raise ValueError("Ed25519 authority required")
    policy=(b"RXCSNP01"+struct.pack("<QII",int(time.time())+a.valid_days*86400,a.minimum_svn,a.required_platform_mask)
            +fixed(a.measurement,48)+hashlib.sha256(cert).digest()
            +hashlib.sha256(a.binary.read_bytes()).digest()+fixed(a.reported_tcb,8))
    with tempfile.TemporaryDirectory() as tmp:
        raw=Path(tmp)/"policy"
        raw.write_bytes(policy)
        sig=run("openssl","pkeyutl","-sign","-inkey",a.authority_key,"-rawin","-in",raw)
    if len(policy)!=144 or len(sig)!=64:raise ValueError("invalid policy or signature size")
    a.out_dir.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,data in [("snp-policy.bin",policy+sig),("snp-vcek.der",cert),("snp-authority.pub",public[len(prefix):])]:
        with (a.out_dir/name).open("xb") as f:f.write(data)

if __name__=="__main__":
    try:
        main()
    except (ValueError,OSError,subprocess.CalledProcessError) as err:
        raise SystemExit(f"SNP policy not created: {err}")
