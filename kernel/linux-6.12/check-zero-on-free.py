#!/usr/bin/env python3
"""Read-only check for effective Linux 6.12 init_on_free in this boot."""
import argparse
import os
import re
import subprocess
import sys

BOOT_LINE = re.compile(
    r"^mem auto-init: stack:[^,\r\n]+, heap alloc:(?:on|off), "
    r"heap free:(on|off)\s*$", re.MULTILINE)
SOURCES = (
    ("dmesg", "--kernel", "--notime", "--color=never"),
    ("journalctl", "-k", "-b", "0", "--no-pager", "--output=cat"),
)

def boot_result(output):
    states = set(BOOT_LINE.findall(output))
    if len(states) > 1:
        return "conflict"
    return next(iter(states), None)

def probe(run=subprocess.run):
    env = {**os.environ, "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    env.pop("SYSTEMD_PAGER", None)
    for cmd in SOURCES:
        try:
            result = run(cmd, capture_output=True, encoding="utf-8",
                         errors="replace", timeout=10, env=env, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode == 0:
            state = boot_result(result.stdout)
            if state is not None:
                return state, cmd[0]
    return None, None

def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    state, source = probe()
    if state == "on":
        print(f"ATIVO: heap free:on no log deste boot ({source}).")
        return 0
    if state == "off":
        print(f"INATIVO: heap free:off no log deste boot ({source}).", file=sys.stderr)
        return 1
    if state == "conflict":
        print("NAO VERIFICADO: registros de boot contraditorios.", file=sys.stderr)
    else:
        print("NAO VERIFICADO: log do kernel deste boot inacessivel ou sem registro.",
              file=sys.stderr)
    return 2

if __name__ == "__main__":
    sys.exit(main())
