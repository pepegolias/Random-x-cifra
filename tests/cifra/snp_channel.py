"""Software fixtures only; never open /dev/sev-guest or contact a provider."""
import hashlib
import runpy
import subprocess
import sys

native, runner = sys.argv[1:]
entry = runpy.run_path(runner)
nonce = bytes(range(32))
cert = b"pinned-certificate-fixture"
core = bytes(32)
preimage = b"RandomX-Cifra/snp-tls/1\x00" + nonce + hashlib.sha256(cert).digest() + core
binding = entry["report_data"](nonce, cert, core)
assert binding == hashlib.sha512(preimage).hexdigest()
assert binding != entry["report_data"](bytes(32), cert, core)
assert binding != entry["report_data"](nonce, cert + b"!", core)
assert binding != entry["report_data"](nonce, cert, bytes([1]) + core[1:])
entry["check_lengths"]((entry["SEAL"], 0, 1280, 1044, 0, 0))
try:
    entry["check_lengths"]((entry["SEAL"], 0, 1280, 1044, 0, 64 * 1024**2 + 1))
except entry["Refused"]:
    pass
else:
    raise AssertionError("oversize WAV must be rejected")
r = subprocess.run([native, "verify", binding, core.hex()], input=b"x" * 1183, check=False)
assert r.returncode != 0
r = subprocess.run([native, "verify", binding, core.hex()], input=b"x" * 1185, check=False)
assert r.returncode != 0
print("8 verificações de vínculo do canal, limites e recusa antes da verificação externa.")
