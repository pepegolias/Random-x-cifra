#!/usr/bin/env python3
"""HTTPS/JSON/Base64 checks with test-only libcurl hooks, not CLI or live API."""
import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build", required=True, type=Path)
    build = ap.parse_args().build.resolve()
    fixture = build / "cifra-entropy-fixture"
    binary = build / "randomx-cifra"
    version = subprocess.check_output([binary, "--version"], text=True, timeout=15)
    if "RXCIFR18" not in version:
        raise SystemExit("FAIL: shipping CLI has wrong format")
    if b"RXC_TEST_" in subprocess.check_output(["strings", binary]):
        raise SystemExit("FAIL: fixture controls in production binary")
    subprocess.run([build / "https-loader-probe"], check=True, timeout=15)

    def data(n):
        return bytes((i * 173 + 91) % 256 for i in range(n))

    def body(n):
        return json.dumps({"Status": 200, "Data": base64.b64encode(data(n)).decode()}).encode()

    with tempfile.TemporaryDirectory(prefix="rxc17-entropy-") as tmp:
        root = Path(tmp)

        def run(n, payload=None, curl=0, http=200, interrupt=False):
            response, log = root / "response", root / "requests"
            if log.exists():
                log.unlink()
            response.write_bytes(body(n) if payload is None else payload)
            env = dict(os.environ, RXC_TEST_RESPONSE=str(response), RXC_TEST_LOG=str(log),
                       RXC_TEST_LENGTH=str(n), RXC_TEST_CURL=str(curl), RXC_TEST_HTTP=str(http),
                       RXC_TEST_INTERRUPT=str(int(interrupt)))
            p = subprocess.run([fixture, str(n)], env=env, capture_output=True, timeout=15)
            if not log.exists():
                raise RuntimeError(f"fixture did not execute HTTPS: return code {p.returncode}, {p.stderr.decode(errors='replace')}")
            if log.read_text() != f"https://csprng.xyz/v1/api?length={n}&format=base64\n":
                raise RuntimeError("unexpected HTTPS request")
            return p

        for n in (1, 2, 3, 1024, 1279, 1280):
            p = run(n)
            if p.returncode != 0 or p.stdout != data(n):
                raise RuntimeError(f"failed binary decode for {n} bytes: {p.returncode}")
        encoded = base64.b64encode(data(1280))
        invalid = (body(32), body(1281), body(1280) + b"{}", body(1280)[:-1], b" " * 8193,
                   b'{"Status":"200","Data":"' + encoded + b'"}',
                   b'{"Status":200,"Data":"' + encoded + b'","Data":"' + encoded + b'"}',
                   b'{"Status":200,"Data":"!' + encoded[1:] + b'"}')
        cases = [run(1280, payload) for payload in invalid]
        cases.extend(run(1280, curl=c, http=h) for c, h in ((60, 200), (28, 200), (0, 302), (0, 500)))
        cases.append(run(1, b'{"Status":200,"Data":"Wx=="}'))
        if any(p.returncode != 1 or p.stdout or p.stderr for p in cases):
            raise RuntimeError("invalid response was accepted or leaked")
        p = run(1280, interrupt=True)
        if p.returncode != 130 or p.stdout or p.stderr:
            raise RuntimeError("cancellation leaked output or reported wrong status")
    print("PASS: production version; test-only HTTPS/Base64 vectors and cancel path")


if __name__ == "__main__":
    main()
