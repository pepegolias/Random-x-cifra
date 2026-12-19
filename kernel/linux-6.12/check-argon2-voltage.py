#!/usr/bin/env python3
"""Read-only check of Linux-side #32 prerequisites on a dedicated host."""
import argparse
from pathlib import Path
import re
import sys


def read(path):
    try:
        with path.open(encoding="ascii") as stream:
            result = stream.read(129)
            return result.strip() if len(result) <= 128 else None
    except (OSError, UnicodeError):
        return None


def absent(path):
    try:
        path.lstat()  # A dangling symlink is not evidence of absence.
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def verify(sysfs, procfs, devfs, cpus):
    errors = []
    # Require a readable inventory: ENOENT alone on a masked filesystem is
    # insufficient. These observations assume a trusted physical host.
    try:
        modules = {line.split()[0] for line in (procfs / "modules").read_text().splitlines()
                   if line.strip()}
    except (OSError, UnicodeError):
        modules = None
    if (modules is None or "msr" in modules or not absent(sysfs / "module/msr") or
            read(procfs / "sys/kernel/modules_disabled") != "1"):
        errors.append("Driver MSR ausente e carregamento de módulos desativado não confirmados")
    try:
        for cpu_dir in (devfs / "cpu").iterdir():
            if re.fullmatch(r"[0-9]+", cpu_dir.name) and not absent(cpu_dir / "msr"):
                errors.append(f"Dispositivo MSR presente ou inacessível: CPU {cpu_dir.name}")
    except FileNotFoundError:
        if not devfs.is_dir() or not absent(devfs / "cpu"):
            errors.append("Inventário de dispositivos MSR indisponível")
    except OSError:
        errors.append("Inventário de dispositivos MSR indisponível")
    for cpu in cpus:
        base = sysfs / f"devices/system/cpu/cpu{cpu}"
        if not base.is_dir() or (not absent(base / "online") and read(base / "online") != "1"):
            errors.append(f"CPU {cpu} indisponível ou offline")
            continue
        policy = base / "cpufreq"
        lo, hi = (read(policy / f"scaling_{floor}_freq") for floor in ("min", "max"))
        if (read(policy / "scaling_governor") != "performance" or not lo or lo != hi
                or not re.fullmatch(r"[1-9][0-9]{0,11}", lo)):
            errors.append(f"CPU {cpu}: política performance com limites iguais não confirmada")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpus", nargs="+", type=int, required=True,
                        help="CPUs físicas usadas pelos workers e pelo coordenador")
    args = parser.parse_args()
    if any(cpu < 0 for cpu in args.cpus):
        parser.error("IDs de CPU devem ser não negativos")
    errors = verify(Path("/sys"), Path("/proc"), Path("/dev"), sorted(set(args.cpus)))
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print("Pré-requisitos Linux observados. Bloqueio no firmware e tensão física não verificados.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
