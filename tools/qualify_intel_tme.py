#!/usr/bin/env python3
"""Read-only Intel MSR qualification. Run separately from the unprivileged CLI."""
import os
from pathlib import Path
import re
import stat
import struct
import tempfile

ONLINE = Path("/sys/devices/system/cpu/online")
BOOT = Path("/proc/sys/kernel/random/boot_id")
TARGET = Path("/run/randomx-cifra-memenc.v1")

def expand(text):
    if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*\n", text):
        raise ValueError("invalid online CPU list")
    seen = set()
    for item in text.strip().split(","):
        first, _, end = item.partition("-")
        lo, hi = int(first), int(end or first)
        if hi < lo or hi >= 65536:
            raise ValueError("unsupported CPU topology")
        cpus = set(range(lo, hi+1))
        if seen & cpus:
            raise ValueError("duplicate CPU")
        seen.update(cpus)
    return sorted(seen)

def qualify():
    if os.geteuid() != 0:
        raise PermissionError("host qualification must be performed by its administrator")
    # The CLI never acquires these privileges or opens MSR devices.
    info = Path("/proc/cpuinfo").read_text()
    vendors = re.findall(r"^vendor_id\s*:\s*(\S+)$", info, re.M)
    flags = re.findall(r"^flags\s*:\s*([^\n]+)$", info, re.M)
    if not vendors or set(vendors) != {"GenuineIntel"} or not flags:
        raise ValueError("Intel host not confirmed")
    if any("hypervisor" in f.split() or "tme" not in f.split() for f in flags):
        raise ValueError("native TME support not confirmed on all online CPUs")
    online = ONLINE.read_text()
    boot = BOOT.read_text()
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n", boot):
        raise ValueError("invalid boot ID")
    for cpu in expand(online):
        fd = os.open(f"/dev/cpu/{cpu}/msr", os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
        try:
            st = os.fstat(fd)
            if not stat.S_ISCHR(st.st_mode) or st.st_uid != 0 or os.major(st.st_rdev) != 202 or os.minor(st.st_rdev) != cpu:
                raise ValueError("invalid MSR device")
            active = struct.unpack("<Q", os.pread(fd, 8, 0x982))[0]
            exclude = struct.unpack("<Q", os.pread(fd, 8, 0x983))[0]
            if active & 3 != 3 or active & (1<<31) or exclude & (1<<11):
                raise ValueError("TME disabled, unlocked, bypassed or has an exclusion")
        finally:
            os.close(fd)
    if online != ONLINE.read_text() or boot != BOOT.read_text():
        raise ValueError("host state changed during qualification")
    fd, path = tempfile.mkstemp(prefix="randomx-cifra-memenc-", dir="/run")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("RXC-MEMENC-1\nintel-tme\n"+boot+online)
            f.flush()
            os.fchmod(f.fileno(),0o644)
            os.fsync(f.fileno())
        os.replace(path,TARGET)
    finally:
        if os.path.exists(path):
            os.unlink(path)
    print("Intel TME qualified for this boot and online CPU set")

if __name__ == "__main__":
    try:
        qualify()
    except (OSError,ValueError,struct.error) as err:
        raise SystemExit("Intel TME not qualified: "+str(err))
