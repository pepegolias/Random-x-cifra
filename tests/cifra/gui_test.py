"""Frontend regressions with synthetic paths; no secret material or crypto."""
import argparse
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[2]
APP = runpy.run_path(str(SOURCE / "tools/randomx-cifra-gui"))


class Dispatch(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        self.binary = self.root / "randomx-cifra"
        self.inputs = {}
        for name in ("in", "key", "target", "iv-user", "cover-wav", "salt", "block",
                     "central-iv", "authority-key", "policy", "previous", "recovery", "public",
                     "seed", "first", "first-key", "second", "second-key", "shareA", "shareB"):
            f = self.root / (name + " ; espaço")
            f.touch()
            self.inputs[name] = str(f)

    def invoke(self, task, values):
        return APP["make_command"](self.binary, task, values)

    def complete(self, task):
        v = {}
        preset = {"day": "2026-12-19", "threshold": "2", "shares": "3",
                  "passes": "4", "slot-capacity": "4096"}
        for flag, _, kind, _ in APP["FORMS"][task]:
            if flag in APP["OPTIONAL"].get(task, ()):
                continue
            if kind == "input":
                v[flag] = self.inputs[flag]
            elif kind == "text":
                v[flag] = preset.get(flag, "1")
            else:
                v[flag] = str(self.root / ("out " + flag))
        if task in ("seal", "unlock"):
            v["key"] = self.inputs["key"]
        return v

    def test_all_forms_dispatch_only_allowlisted_flags(self):
        tools = [task for tasks in APP["TOOL_GROUPS"].values() for task in tasks]
        self.assertEqual(set(tools) | {"seal", "unlock"}, set(APP["FORMS"]))
        self.assertEqual(len(tools), len(set(tools)))
        self.assertEqual(set(APP["WORDS"]), set(APP["FORMS"]))
        self.assertNotIn("security-init", APP["FORMS"])
        self.assertNotIn("--prepare-sleep", APP["FORMS"])
        for task, fields in APP["FORMS"].items():
            with self.subTest(task=task):
                values = self.complete(task)
                cmd = self.invoke(task, values)
                self.assertEqual(cmd[:2], [str(self.binary), task])
                self.assertEqual(cmd[2::2], ["--"+f for f, *_ in fields if f in values])
                with self.assertRaises(ValueError):
                    self.invoke(task, dict(values, unexpected="do not send"))

    def test_seal_shares_profile_portable_and_wav(self):
        v = self.complete("seal")
        del v["key"]
        v.update({"key-share": (self.inputs["shareA"], self.inputs["shareB"]),
                  "kdf-profile":"gpu-stream29", "portable":True, "cover-wav":self.inputs["cover-wav"]})
        a = self.invoke("seal", v)
        self.assertNotIn("--key", a)
        indexes = [i for i,x in enumerate(a) if x=="--key-share"]
        self.assertEqual([a[i+1] for i in indexes], list(v["key-share"]))
        self.assertEqual(a[a.index("--cover-wav")+1], self.inputs["cover-wav"])
        self.assertEqual(a[a.index("--kdf-profile")+1], "gpu-stream29")
        self.assertEqual(a[-1], "--portable")
        for vals in (dict(v, key=self.inputs["key"]),
                     {**v,"key-share":(self.inputs["shareA"],self.inputs["shareA"])},
                     {**v,"key-share":()}, {**v,"kdf-profile":"inexistente"},
                     {**v,"iv-state":self.inputs["shareA"]}):
            with self.assertRaises(ValueError):
                self.invoke("seal", vals)

    def test_no_overwrites_and_advanced_validation(self):
        for task, values in (
            ("unlock",{**self.complete("unlock"),"out":self.inputs["in"]}),
            ("key-split",{**self.complete("key-split"),"threshold":"4"}),
            ("cost-check",{**self.complete("cost-check"),"upgrade-out":str(self.root/"new")}),
            ("iv-derive",{**self.complete("iv-derive"),"day":"2026-02-29"}),
        ):
            with self.subTest(task=task), self.assertRaises(ValueError):
                self.invoke(task,values)
        v=self.complete("key-split")
        self.assertIn("--out-prefix",self.invoke("key-split",v))
        Path(v["out-prefix"]+".2.rxshare").touch()
        with self.assertRaises(ValueError):
            self.invoke("key-split",v)
        self.assertEqual(set(APP["CONFIRM"]), {"iv-journal-migrate", "policy-advance", "salt-enroll-counter"})

    def test_package_and_checkout_binary_resolution(self):
        for name in ("bin", "tools"):
            (self.root / name).mkdir()
        (self.root / "Makefile.cifra").touch()
        self.assertEqual(APP["resolve_binary"](self.root/"bin"/"randomx-cifra-gui"),self.root/"bin"/"randomx-cifra")
        self.assertEqual(APP["resolve_binary"](self.root/"tools"/"randomx-cifra-gui"),self.root/"build-cifra"/"randomx-cifra")


def window_smoke(binary):
    import tkinter as tk
    from tkinter import ttk
    real_tk=tk.Tk
    errors=[]
    visited=[]
    def window():
        root=real_tk()
        def accept_error(_kind,value,_tb):
            errors.append(value)
            root.destroy()
        root.report_callback_exception=accept_error
        def find(parent, cls, title):
            for child in parent.winfo_children():
                if isinstance(child, cls) and child.cget("text") == title:
                    return child
                widget=find(child,cls,title)
                if widget is not None:
                    return widget
            return None
        def exercise():
            for title in ("Abrir / decifrar","Cifrar"):
                find(root,ttk.Button,title).invoke()
                assert find(root,ttk.Label,title) is not None,title
            for tasks in APP["TOOL_GROUPS"].values():
                for command in tasks:
                    title=APP["WORDS"][command]
                    find(root,ttk.Button,"Ferramentas").invoke()
                    picker=next(w for w in root.winfo_children() if isinstance(w,tk.Toplevel))
                    find(picker,ttk.Button,title).invoke()
                    assert find(root,ttk.Label,title) is not None,title
                    visited.append(command)
            root.destroy()
        root.after(10,exercise)
        return root
    with patch.object(tk,"Tk",window):
        APP["desktop"](binary)
    if errors:
        raise errors[0]
    assert set(visited)==set(APP["FORMS"])-{"seal","unlock"}
    print(f"PASS: Tk abriu e navegou {len(visited)+2} telas usando o executável indicado.")


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--window",type=Path)
    option=parser.parse_args()
    if option.window:
        binary=option.window.resolve()
        assert "RXCIFR19" in APP["describe_backend"](binary)
        window_smoke(binary)
    else:
        unittest.main(argv=[__file__])
