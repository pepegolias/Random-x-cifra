"""Fixture only: no fake TPM option exists in the deployed CLI."""
import importlib.machinery
import importlib.util
from pathlib import Path
import tempfile
import unittest
from cryptography.exceptions import InvalidTag
from unittest.mock import patch

root = Path(__file__).resolve().parents[2]
loader = importlib.machinery.SourceFileLoader("rxc_pcr", str(root / "tools/randomx-cifra-tpm"))
spec = importlib.util.spec_from_loader(loader.name, loader)
m = importlib.util.module_from_spec(spec)
loader.exec_module(m)
PARENT = "0x81000042"
PROFILE = bytes(range(256))
KEY = bytes(range(256)) * 5


class Fixture:
    def __init__(self):
        self.state = PROFILE
        self.calls = []
        self.kek = None

    def run(self, tool, *args, data=None):
        self.calls.append(tool)
        def opt(name):
            return args[args.index(name) + 1]
        if tool == "pcrread":
            assert args[-1] == m.PCR
            Path(opt("-o")).write_bytes(self.state)
        if tool == "createpolicy":
            assert opt("-g") == "sha256" and opt("-l") == m.PCR
            assert Path(opt("-f")).read_bytes() == PROFILE
            Path(opt("-L")).write_bytes(b"policy")
        if tool == "create":
            assert opt("-a") == "fixedtpm|fixedparent"
            assert opt("-i") == "-" and opt("-G") == "keyedhash"
            assert Path(opt("-L")).read_bytes() == b"policy"
            self.kek = data
            Path(opt("-u")).write_bytes(b"testpublic")
            Path(opt("-r")).write_bytes(b"testprivate")
        if tool == "load":
            Path(opt("-c")).write_bytes(b"testcontext")
        if tool == "unseal":
            assert opt("-p").startswith("pcr:" + m.PCR + "=")
            assert Path(opt("-p").split("=", 1)[1]).read_bytes() == self.state
            return self.kek
        return b""


class Tests(unittest.TestCase):
    def test_roundtrip_drift_wrong_type_and_tampering(self):
        t = Fixture()
        with patch.object(m, "run", t.run), tempfile.TemporaryDirectory() as d:
            w = Path(d)
            blob = m.seal(w, PARENT, PROFILE, m.KEY, KEY)
            self.assertTrue(all(x not in blob for x in (KEY, t.kek)))
            self.assertEqual(m.unseal(w, PARENT, PROFILE, m.KEY, blob), KEY)
            self.assertEqual(t.calls[-1], "flushcontext")
            calls = len(t.calls)
            with self.assertRaises(m.Refused):
                m.unseal(w, PARENT, PROFILE, m.SALT, blob)
            self.assertEqual(len(t.calls), calls)
            with self.assertRaises(InvalidTag):
                m.unseal(w, PARENT, PROFILE, m.KEY, blob[:-1] + bytes([blob[-1] ^ 1]))
            t.state = b"x" * m.PCR_LEN
            calls = len(t.calls)
            with self.assertRaises(m.Refused):
                m.unseal(w, PARENT, PROFILE, m.KEY, blob)
            self.assertEqual(t.calls[calls:], ["pcrread"])

    def test_inherited_memfd_delivers_key_and_is_sealed(self):
        c = "import os,sys,fcntl; p=sys.argv[-1]; assert open(p,'rb').read()==bytes(range(256))*5; assert fcntl.fcntl(int(p.split('/')[-1]),getattr(fcntl,'F_GET_SEALS',1034))&0x8"
        self.assertEqual(m.invoke("/usr/bin/python3", "-c", [c], KEY), 0)

    def test_output_does_not_replace(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bundle"
            m.publish(p, b"first")
            with self.assertRaises(FileExistsError):
                m.publish(p, b"second")
            self.assertEqual(p.read_bytes(), b"first")


if __name__ == "__main__":
    unittest.main()
