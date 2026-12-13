#!/usr/bin/env python3
"""Check real startup admission, with no loader override or secrets."""
import argparse
import os
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path)
parser.add_argument("expected", choices=("active", "inactive"))
args = parser.parse_args()
binary = str(args.binary.resolve(strict=True))
env = {k: v for k, v in os.environ.items()
       if not k.startswith("LD_") and k != "GLIBC_TUNABLES"}

def run(command):
    return subprocess.run([binary, command], env=env, capture_output=True,
                          text=True, timeout=30, check=False)

observed = run("--cet-check")
if args.expected == "active":
    assert observed.returncode == 0, observed
    assert "ativa desde o startup, travada e herdada" in observed.stdout, observed
else:
    assert observed.returncode == 1 and "CET shadow stack inativa" in observed.stderr, observed
    # Exercise an operational entry before hardware checks or secret loading.
    operation = run("--security-check")
    assert operation.returncode == 1 and "CET shadow stack inativa" in operation.stderr, operation
print("PASS: native startup SHSTK " + args.expected)
