#!/usr/bin/env python3
from pathlib import Path
from tempfile import TemporaryDirectory
import runpy

root = Path(__file__).resolve().parents[2]
verify = runpy.run_path(str(root / "kernel/linux-6.12/check-argon2-power.py"))["verify"]
with TemporaryDirectory() as d:
    sysfs = Path(d)
    def put(name, value):
        f = sysfs / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(value)
    shallow = "cpu3/cpuidle/state0/"
    deep = "cpu3/cpuidle/state1/"
    put("cpufreq/boost", "0")
    put(shallow + "disable", "0")
    put(shallow + "latency", "2")
    put(deep + "disable", "1")
    put(deep + "latency", "100")
    assert not verify(sysfs, [3], 2), "valid policy rejected"
    put(deep + "disable", "0")
    assert "profundo" in " ".join(verify(sysfs, [3], 2)), "enabled deep state accepted"
    put(deep + "disable", "1")
    put("intel_pstate/no_turbo", "0")
    assert verify(sysfs, [3], 2), "enabled turbo accepted"
    put("intel_pstate/no_turbo", "1")
    assert verify(sysfs, [3, 4], 2), "missing CPU accepted"
    put("cpu3/online", "0")
    assert verify(sysfs, [3], 2), "offline CPU accepted"
    put("cpu3/online", "1")
    (sysfs / (deep + "latency")).unlink()
    assert verify(sysfs, [3], 2), "missing idle metadata accepted"
print("PASS: six power-profile checks on synthetic sysfs")
