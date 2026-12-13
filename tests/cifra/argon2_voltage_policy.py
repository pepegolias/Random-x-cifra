from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[2]
spec = spec_from_file_location("voltage32", root / "kernel/linux-6.12/check-argon2-voltage.py")
policy = module_from_spec(spec)
spec.loader.exec_module(policy)

with TemporaryDirectory() as temp:
    base = Path(temp)
    sys, proc, dev = (base / name for name in ("sys", "proc", "dev"))
    dev.mkdir()

    def put(path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)
        return path

    bounds = sys / "devices/system/cpu/cpu0/cpufreq"
    gov = put(bounds / "scaling_governor", "performance\n")
    put(bounds / "scaling_min_freq", "2400000\n")
    hi = put(bounds / "scaling_max_freq", "2400000\n")
    modules = put(proc / "modules", "")
    off = put(proc / "sys/kernel/modules_disabled", "1\n")
    check = lambda cpus=(0,): policy.verify(sys, proc, dev, cpus)
    assert check() == []
    assert check((0, 1))
    msr = put(dev / "cpu/7/msr", "")  # Also reject a device outside the selected CPU set.
    assert check()
    msr.unlink()
    off.write_text("0")
    assert check()
    off.write_text("1")
    modules.write_text("msr 16384 0 - Live 0x0\n")
    assert check()
    modules.write_text("")
    gov.write_text("powersave")
    assert check()
    gov.write_text("performance")
    hi.write_text("2600000")
    assert check()
    hi.write_text("2400000")
    hi.unlink()
    assert check()
print("PASS: Linux-side voltage profile; disposable file fixtures only")
