#!/usr/bin/env python3
"""Generate synthetic signed quotes; not evidence from actual SNP firmware."""
import datetime
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

def run():
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        ca=ed25519.Ed25519PrivateKey.generate()
        vcek=ec.generate_private_key(ec.SECP384R1())
        dn=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Synthetic VCEK fixture")])
        cert=(x509.CertificateBuilder().subject_name(dn).issuer_name(dn)
              .public_key(vcek.public_key()).serial_number(1)
              .not_valid_before(datetime.datetime(2024,1,1, tzinfo=datetime.timezone.utc))
              .not_valid_after(datetime.datetime(2030,1,1, tzinfo=datetime.timezone.utc))
              .sign(vcek,hashes.SHA384()).public_bytes(serialization.Encoding.DER))
        (root/"authority").write_bytes(ca.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
        (root/"vcek").write_bytes(cert)
        tcb=bytes.fromhex("030400000000171f")
        measure=bytes([0x44])*48
        policy=b"RXCSNP01"+struct.pack("<QII",1797030500,3,0x20)+measure+hashlib.sha256(cert).digest()+bytes([0x76])*32+tcb
        (root/"policy").write_bytes(policy+ca.sign(policy))
        short=(x509.CertificateBuilder().subject_name(dn).issuer_name(dn)
               .public_key(vcek.public_key()).serial_number(2)
               .not_valid_before(datetime.datetime.fromtimestamp(1797029900,datetime.timezone.utc))
               .not_valid_after(datetime.datetime.fromtimestamp(1797030400,datetime.timezone.utc))
               .sign(vcek,hashes.SHA384()).public_bytes(serialization.Encoding.DER))
        short_policy=policy[:72]+hashlib.sha256(short).digest()+policy[104:]
        (root/"short-cert").write_bytes(short)
        (root/"short-cert-policy").write_bytes(short_policy+ca.sign(short_policy))
        for name,debug,change in (("quote",False,""),("debug-policy",True,""),("bad-tcb",False,"reported"),("bad-launch",False,"launch"),("no-mitigation",False,"alias"),("remote-quote",False,"")):
            report=bytearray(1184)
            struct.pack_into("<IIQ",report,0,2,3,(1<<19) if debug else 0)
            struct.pack_into("<I",report,0x34,1)
            report[0x50:0x90]=bytes([0xa3])*64
            report[0x90:0xc0]=measure
            for start in (0x38,0x180,0x1e0,0x1f0):report[start:start+8]=tcb
            if change!="alias":report[0x40]=0x20
            if change=="reported":report[0x186]^=1
            if change=="launch":report[0x1f6]^=1
            if name=="remote-quote":
                prefix=b"RXCSNR01"+bytes([0x61])*32+bytes([0x76])*32
                challenge=bytes([0x62])*32
                report[0x50:0x90]=hashlib.sha512(prefix+challenge).digest()
            r,s=decode_dss_signature(vcek.sign(bytes(report[:672]),ec.ECDSA(hashes.SHA384())))
            report[672:744]=r.to_bytes(72,"little")
            report[744:816]=s.to_bytes(72,"little")
            (root/name).write_bytes(report)
            if name=="remote-quote":
                remote=ed25519.Ed25519PrivateKey.from_private_bytes(bytes([0x63])*32)
                approved=b"RXC-SNP remote approval v1\0"+challenge+prefix+bytes(report)
                (root/"remote-approval").write_bytes(remote.sign(approved))
        subprocess.run([sys.argv[1],str(root)],check=True)
        if len(sys.argv)==2:return
        # Exercise the offline policy tool with a complete synthetic
        # ARK->ASK->VCEK chain and verify that a bad ARK pin writes nothing.
        ark=ec.generate_private_key(ec.SECP384R1())
        ask=ec.generate_private_key(ec.SECP384R1())
        def issue(name,key,parent_name,parent_key,is_ca):
            subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
            issuer=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,parent_name)])
            return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(datetime.datetime(2024,1,1,tzinfo=datetime.timezone.utc))
                    .not_valid_after(datetime.datetime(2030,1,1,tzinfo=datetime.timezone.utc))
                    .add_extension(x509.BasicConstraints(ca=is_ca,path_length=None),critical=True)
                    .sign(parent_key,hashes.SHA384()).public_bytes(serialization.Encoding.PEM))
        chain=[
            ("ark.pem",issue("Fixture ARK",ark,"Fixture ARK",ark,True)),
            ("ask.pem",issue("Fixture ASK",ask,"Fixture ARK",ark,True)),
            ("vcek.pem",issue("SEV-VCEK",vcek,"Fixture ASK",ask,False))]
        for name,data in chain:(root/name).write_bytes(data)
        (root/"key.pem").write_bytes(ca.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        (root/"elf").write_bytes(b"fixture binary")
        clock=root/"fixture-time"
        clock.write_text("#!/bin/sh\n[ \"$1\" = --roughtime-check ] || exit 1\nprintf \"RXC-ROUGHTIME-1 1797029999 1797030001\\n\"\n")
        clock.chmod(0o700)
        cmd=[sys.executable,sys.argv[2],"--time-cli",clock,"--ark",root/"ark.pem","--ask",root/"ask.pem","--vcek",root/"vcek.pem",
             "--authority-key",root/"key.pem","--binary",root/"elf","--minimum-svn","3",
             "--measurement",measure.hex(),"--reported-tcb",tcb.hex()]
        good=cmd+["--ark-sha256",hashlib.sha256(chain[0][1]).hexdigest(),"--out-dir",root/"enrolled"]
        subprocess.run(good,check=True)
        signed=(root/"enrolled"/"snp-policy.bin").read_bytes()
        assert len(signed)==208 and signed[:8]==b"RXCSNP01"
        ca.public_key().verify(signed[144:],signed[:144])
        assert struct.unpack_from("<Q",signed,8)[0]==1797029999+14*86400
        clock.write_text("#!/bin/sh\nexit 1\n")
        failed=cmd+["--ark-sha256",hashlib.sha256(chain[0][1]).hexdigest(),"--out-dir",root/"no-time"]
        assert subprocess.run(failed,capture_output=True).returncode!=0 and not (root/"no-time").exists()
        bad=cmd+["--ark-sha256","00"*32,"--out-dir",root/"rejected"]
        assert subprocess.run(bad,capture_output=True).returncode!=0 and not (root/"rejected").exists()
        print("PASS policy issuer validates the synthetic ARK/ASK/VCEK chain and refuses a bad pin")
if __name__=="__main__":run()
