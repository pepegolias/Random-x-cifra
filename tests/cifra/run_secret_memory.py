#!/usr/bin/env python3
"""Record positive, negative and native capability scenarios, without secrets."""
import argparse,datetime,hashlib,json,re,subprocess
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--build',required=True);p.add_argument('--report',required=True);a=p.parse_args()
scenarios=['native','overflow','enosys','eperm','truncate','map','nohuge','nodump','nofork','close','limit','unlocked','smaps-unreadable','kernel-access','gup-denied','gup-absent','gup-global-efault','gup-wrong-error','gup-short','gup-bad-control','rng-eintr','rng-short','rng-fail','rng-zero','rng-partial-fail','unmap']
results=[]
for mode in scenarios:
    r=subprocess.run([str(Path(a.build)/'secret-memory-tests'),mode],capture_output=True,text=True,timeout=30)
    want=74 if mode in ['rng-fail','rng-zero','rng-partial-fail','unmap'] else 0
    ok=r.returncode==want and (mode not in ['rng-fail','rng-zero','rng-partial-fail'] or r.stdout=='ZEROED\n')
    if mode=='unmap':ok=ok and r.stdout=='UNMAP_AFTER_ERASURE\n'
    row=dict(mode=mode,exit=r.returncode,expected=want,passed=ok,stdout=r.stdout,stderr=r.stderr)
    results.append(row);print(json.dumps(row),flush=True)
files=['src/secure_memory.c','src/direct_syscalls.c','src/direct_syscalls.h','src/direct_syscall_raw.c','tests/cifra/secret_memory.c','tests/cifra/run_secret_memory.py']
receipt=dict(at=datetime.datetime.now(datetime.timezone.utc).isoformat(),scenarios=results,source_hashes={p:hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in files},binary_sha256=hashlib.sha256((Path(a.build)/'secret-memory-tests').read_bytes()).hexdigest(),limitations=['Process-wide mlockall substituted in test only.','Except native scenario, memfd_create backs synthetic allocations; VMA flags/GUP refusal are simulated and syscall failures injected.','Native capability refusal is a passing safety result, not proof of successful secretmem isolation.','No full-cost KDF, physical DMA, or global IOMMU exclusion test.'])
Path(a.report).write_text(json.dumps(receipt,indent=2)+'\n')
raise SystemExit(0 if all(r['passed'] for r in results) else 1)
