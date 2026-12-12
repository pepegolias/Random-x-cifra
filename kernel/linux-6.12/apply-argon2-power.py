#!/usr/bin/env python3
"""Apply or undo the Argon2 CPU power profile on a dedicated Linux host."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import signal
import stat
import sys

ROOT = Path("/sys/devices/system/cpu")
BOOST = {"intel_pstate/no_turbo": "1", "cpufreq/boost": "0"}
IDLE = re.compile(r"cpu[0-9]{1,6}/cpuidle/state[0-9]{1,3}/disable")
MAX_SNAPSHOT = 256 * 1024
verify = runpy.run_path(str(Path(__file__).with_name("check-argon2-power.py")))["verify"]

def read(root, path):
    return (root / path).read_text(encoding="ascii").strip()

def write(root, path, value):
    with (root / path).open("w", encoding="ascii") as f:
        if f.write(value + "\n") != len(value) + 1:
            raise OSError("escrita curta em " + path)
    if read(root, path) != value:
        raise OSError("kernel não confirmou " + path)

def plan(root, cpus, max_latency):
    targets = {}
    for path, off in BOOST.items():
        if (root / path).exists():
            targets[path] = off
    if not targets:
        raise ValueError("Nenhum controle de boost suportado")
    for cpu in sorted(set(cpus)):
        if not isinstance(cpu, int) or not 0 <= cpu <= 999999:
            raise ValueError("CPU inválida")
        folder = root / f"cpu{cpu}"
        online = folder / "online"
        if not folder.is_dir() or online.exists() and online.read_text().strip() != "1":
            raise ValueError(f"CPU {cpu} ausente ou offline")
        states = sorted((folder / "cpuidle").glob("state*"))
        if not states:
            raise ValueError(f"CPU {cpu} não expõe estados ociosos")
        for state in states:
            latency = (state / "latency").read_text(encoding="ascii").strip()
            path = str((state / "disable").relative_to(root))
            if not IDLE.fullmatch(path) or not re.fullmatch(r"[0-9]{1,10}", latency):
                raise ValueError(f"CPU {cpu} tem metadados de idle inválidos")
            # Even shallow states need readable metadata before changing the host.
            if read(root, path) not in ("0", "1"):
                raise ValueError("Valor inesperado em " + path)
            if int(latency) > max_latency:
                targets[path] = "1"
    changes = []
    for path, off in targets.items():
        before = read(root, path)
        if before not in ("0", "1"):
            raise ValueError("Valor inesperado em " + path)
        if before != off:
            changes.append([path, before, off])
    return changes

def snapshot(boot, changes):
    data = json.dumps({"version": 1, "boot": boot, "changes": changes}).encode("ascii")
    if len(data) > MAX_SNAPSHOT:
        raise ValueError("Perfil grande demais")
    return data

def decode(data, boot):
    if len(data) > MAX_SNAPSHOT:
        raise ValueError("Snapshot grande demais")
    obj = json.loads(data)
    if not isinstance(obj, dict) or obj.get("version") != 1 or obj.get("boot") != boot:
        raise ValueError("Snapshot não pertence a esta versão/boot")
    changes = obj.get("changes")
    if not isinstance(changes, list):
        raise ValueError("Lista de alterações inválida")
    seen = set()
    for item in changes:
        if not isinstance(item, list) or len(item) != 3 or any(not isinstance(x, str) for x in item):
            raise ValueError("Registro inválido no snapshot")
        path, before, after = item
        if (path in seen or before not in ("0", "1") or before == after or
            (path not in BOOST and not IDLE.fullmatch(path)) or after != BOOST.get(path, "1")):
            raise ValueError("Caminho ou valor inválido no snapshot")
        seen.add(path)
    return changes

def save(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_EXCL | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    dir_fd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)

def load(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o077:
            raise ValueError("Snapshot deve ser arquivo privado do operador")
        return f.read(MAX_SNAPSHOT + 1)

def restore(root, changes, setter=write):
    failed = []
    for path, before, after in reversed(changes):
        try:
            current = read(root, path)
            if current == after:
                setter(root, path, before)
            elif current != before:
                failed.append(path)
        except (OSError, ValueError):
            failed.append(path)
    return failed

def apply(root, changes, validate, setter=write):
    attempted = []
    try:
        for path, before, after in changes:
            if read(root, path) != before:
                raise OSError("Configuração mudou antes da aplicação: " + path)
            attempted.append([path, before, after])
            setter(root, path, after)
        errors = validate()
        if errors:
            raise OSError("; ".join(errors))
    except BaseException:
        failed = restore(root, attempted, setter)
        if failed:
            print("Restauração incompleta; preserve o snapshot: " + ", ".join(failed),
                  file=sys.stderr)
        raise

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("apply", "restore"))
    p.add_argument("--snapshot", required=True, type=Path)
    p.add_argument("--cpus", nargs="+", type=int)
    p.add_argument("--max-idle-latency-us", type=int)
    a = p.parse_args()
    if a.action == "apply" and (not a.cpus or a.max_idle_latency_us is None or a.max_idle_latency_us < 0):
        p.error("informe CPUs e limite de latência do host")
    if os.geteuid() != 0:
        p.error("execute como administrador autorizado no host dedicado")
    def interrupted(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if a.action == "apply":
            changes = plan(ROOT, a.cpus, a.max_idle_latency_us)
            save(a.snapshot, snapshot(boot, changes))
            apply(ROOT, changes, lambda: verify(ROOT, sorted(set(a.cpus)), a.max_idle_latency_us))
            print(f"Perfil aplicado e conferido: {len(changes)} controles alterados.")
        else:
            failed = restore(ROOT, decode(load(a.snapshot), boot))
            if failed:
                raise OSError("Restauração incompleta: " + ", ".join(failed))
            print("Perfil anterior restaurado.")
        return 0
    except KeyboardInterrupt:
        print("Interrompido; preserve o snapshot para conferir o estado.", file=sys.stderr)
        return 130
    except (OSError, ValueError) as ex:
        print(f"Operação recusada ou não concluída: {ex}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
