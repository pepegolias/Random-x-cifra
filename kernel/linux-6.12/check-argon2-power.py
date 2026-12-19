#!/usr/bin/env python3
"""Read-only snapshot of exposed Linux CPU boost and idle controls."""
import argparse
from pathlib import Path
import re
import sys

def verify(root, cpus, max_latency):
    """Return reasons the requested profile cannot be confirmed."""
    errors = []
    def read(path):
        try:
            return path.read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            return None
    controls = (("intel_pstate/no_turbo", "1"), ("cpufreq/boost", "0"))
    observed = False
    for name, off in controls:
        path = root / name
        value = read(path)
        if value is not None:
            observed = True
            if value != off:
                errors.append(f"{name}: boost não confirmado como desativado")
        elif path.exists():
            errors.append(f"{name}: controle inacessível")
    if not observed:
        errors.append("Nenhum controle de boost suportado foi lido")
    for cpu in cpus:
        folder = root / f"cpu{cpu}"
        if not folder.is_dir() or (folder / "online").exists() and read(folder / "online") != "1":
            errors.append(f"CPU {cpu}: indisponível ou offline")
            continue
        states = sorted((folder / "cpuidle").glob("state*"))
        if not states:
            errors.append(f"CPU {cpu}: estados cpuidle não puderam ser verificados")
        for state in states:
            disabled, latency = read(state / "disable"), read(state / "latency")
            if disabled not in ("0","1") or not latency or not re.fullmatch(r"[0-9]{1,10}", latency):
                errors.append(f"CPU {cpu} {state.name}: metadados de idle indisponíveis")
            elif disabled=="0" and int(latency)>max_latency:
                errors.append(f"CPU {cpu} {state.name}: estado profundo continua ativo")
    return errors

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cpus", nargs="+", type=int, required=True)
    p.add_argument("--max-idle-latency-us", type=int, required=True,
                   help="limite documentado para os estados rasos no perfil do host")
    a = p.parse_args()
    if a.max_idle_latency_us < 0 or any(i < 0 for i in a.cpus):
        p.error("CPUs e limite devem ser inteiros não negativos")
    errors = verify(Path("/sys/devices/system/cpu"), sorted(set(a.cpus)), a.max_idle_latency_us)
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print("Controles de boost e idle conferem neste instante; isso não mede vazamento físico.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
