#!/usr/bin/env python3
"""Compile disposable SELinux policies via libsepol, never load a host policy."""
import ctypes as c
from ctypes.util import find_library
from pathlib import Path

lib = c.CDLL(find_library("sepol") or "libsepol.so.2")
vp = c.c_void_p
lib.cil_db_init.argtypes = [c.POINTER(vp)]
lib.cil_db_init.restype = None
lib.cil_db_destroy.argtypes = [c.POINTER(vp)]
lib.cil_db_destroy.restype = None
lib.cil_add_file.argtypes = [vp, c.c_char_p, c.c_char_p, c.c_size_t]
lib.cil_add_file.restype = c.c_int
lib.cil_compile.argtypes = [vp]
lib.cil_compile.restype = c.c_int
lib.cil_build_policydb.argtypes = [vp, c.POINTER(vp)]
lib.cil_build_policydb.restype = c.c_int
lib.sepol_policydb_free.argtypes = [vp]
lib.sepol_policydb_free.restype = None

base = b"""
(class process (sigstop sigkill ptrace))
(classorder (process))
(sid kernel)
(sidorder (kernel))
(sensitivity s0)
(sensitivityorder (s0))
(level low (s0))
(levelrange rng (low low))
(user system_u)
(role system_r)
(type rxc_cifra_t)
(type rxc_supervisor_t)
(type test_untrusted_t)
(roletype system_r rxc_cifra_t)
(roletype system_r rxc_supervisor_t)
(roletype system_r test_untrusted_t)
(userrole system_u system_r)
(userlevel system_u low)
(userrange system_u rng)
(sidcontext kernel (system_u system_r rxc_supervisor_t rng))
"""
fragment = (Path(__file__).resolve().parents[2] / "deploy/selinux/rxc-sigstop.cil").read_bytes()

def compile_policy(extra):
    db, policy = vp(), vp()
    lib.cil_db_init(c.byref(db))
    try:
        for name, source in [(b"fixture", base), (b"fragment", fragment), (b"extra", extra)]:
            if source and lib.cil_add_file(db, name, source, len(source)) != 0:
                raise RuntimeError("cannot parse CIL fixture input")
        return lib.cil_compile(db) == 0 and lib.cil_build_policydb(db, c.byref(policy)) == 0
    finally:
        if policy:
            lib.sepol_policydb_free(policy)
        lib.cil_db_destroy(c.byref(db))

if not compile_policy(b""):
    raise SystemExit("FAIL: valid confined policy did not compile")
print("PASS: CIL policy compiles with a dedicated supervisor", flush=True)
if compile_policy(b"(allow test_untrusted_t rxc_cifra_t (process (sigstop)))"):
    raise SystemExit("FAIL: policy compiler accepted a conflicting SIGSTOP grant")
print("PASS: a conflicting SIGSTOP grant is rejected", flush=True)
if not compile_policy(b"(allow test_untrusted_t rxc_cifra_t (process (sigkill)))"):
    raise SystemExit("FAIL: fragment unintentionally changed separate signal permissions")
print("PASS: the assertion is specific to SIGSTOP", flush=True)
for domain in (b"test_untrusted_t", b"rxc_supervisor_t", b"rxc_cifra_t"):
    rule = b"(allow " + domain + b" rxc_cifra_t (process (ptrace)))"
    if compile_policy(rule):
        raise SystemExit("FAIL: compiler accepted ptrace into Cifra from " + domain.decode())
    print("PASS: rejected ptrace into Cifra from " + domain.decode(), flush=True)
if not compile_policy(b"(allow rxc_supervisor_t test_untrusted_t (process (ptrace)))"):
    raise SystemExit("FAIL: fragment unexpectedly changed ptrace to another target")
print("PASS: ptrace assertion only covers Cifra as target", flush=True)
