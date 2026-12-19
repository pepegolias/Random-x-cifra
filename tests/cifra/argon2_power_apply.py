#!/usr/bin/env python3
"""Exercise real file writes and failures only on a synthetic sysfs."""
from pathlib import Path
from tempfile import TemporaryDirectory
import runpy

root = Path(__file__).resolve().parents[2]
m = runpy.run_path(str(root / "kernel/linux-6.12/apply-argon2-power.py"))
with TemporaryDirectory() as d:
    fake = Path(d)
    shallow = "cpu3/cpuidle/state0/"
    deep = "cpu3/cpuidle/state1/"
    boost = "cpufreq/boost"
    for path, value in [(boost,"1"),(shallow+"latency","2"),(shallow+"disable","0"),
                        (deep+"latency","100"),(deep+"disable","0")]:
        f = fake / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(value)
    changes = m["plan"](fake,[3],2)
    validate = lambda: m["verify"](fake,[3],2)
    assert changes == [[boost,"1","0"],[deep+"disable","0","1"]]
    snap = fake / "rollback.json"
    m["save"](snap,m["snapshot"]("boot-A",changes))
    assert m["decode"](m["load"](snap),"boot-A") == changes
    try:
        m["save"](snap,b"wrong")
        raise AssertionError("snapshot overwritten")
    except FileExistsError:
        pass
    for data, boot in [(m["load"](snap),"boot-B"),
                       (m["snapshot"]("boot-A",[["../other","0","1"]]),"boot-A")]:
        try:
            m["decode"](data,boot)
            raise AssertionError("unsafe snapshot accepted")
        except ValueError:
            pass
    m["apply"](fake,changes,validate)
    assert not validate() and m["read"](fake,shallow+"disable") == "0"
    assert not m["restore"](fake,changes)
    assert m["read"](fake,boost) == "1" and m["read"](fake,deep+"disable") == "0"
    def writer(r,path,val):
        m["write"](r,path,val)
        if path==deep+"disable" and val=="1":
            raise OSError("simulated failure after write")
    try:
        m["apply"](fake,changes,validate,writer)
        raise AssertionError("injected failure ignored")
    except OSError:
        assert m["read"](fake,boost) == "1" and m["read"](fake,deep+"disable") == "0"
    try:
        m["apply"](fake,changes,lambda:["failed readback profile"])
        raise AssertionError("profile verification failure ignored")
    except OSError:
        assert m["read"](fake,boost) == "1" and m["read"](fake,deep+"disable") == "0"
print("PASS power profile: scoped application, restore, snapshot and injected rollback")
