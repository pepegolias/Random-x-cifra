"""Interoperability: the C++ verifier talks to the actual host signer on a socketpair."""
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

binary = Path(sys.argv[1]).resolve()
helper = Path(__file__).resolve().parents[2] / "tools/signed-seed-host.py"
with tempfile.TemporaryDirectory(prefix="rxc-seed-test-") as directory:
    pem = Path(directory) / "test-only.pem"
    private = Ed25519PrivateKey.from_private_bytes(b"1" * 32)
    pem.write_bytes(private.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    cases = (("current VM generation", "23" * 16, 0o600, (0, 0)),
             ("different VM generation", "24" * 16, 0o600, (1, 2)),
             ("readable private key", "23" * 16, 0o644, (1, 2)))
    for name, generation, permissions, expected in cases:
        os.chmod(pem, permissions)
        left, right = socket.socketpair()
        with left, right:
            server = subprocess.Popen([sys.executable, str(helper), "--fd", str(left.fileno()),
                                        "--key", str(pem), "--generation", generation],
                                       pass_fds=(left.fileno(),), stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE)
            client = subprocess.Popen([str(binary), str(right.fileno())],
                                       pass_fds=(right.fileno(),), stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE)
            left.close()
            right.close()
            server.communicate(timeout=5)
            client.communicate(timeout=5)
            assert (server.returncode, client.returncode) == expected, (
                name, server.returncode, client.returncode)
            print("PASS", name)
