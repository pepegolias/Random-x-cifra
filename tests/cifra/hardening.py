#!/usr/bin/env python3
"""OS memory protection, cleanup ordering, fault injection, and CLI checks."""
import argparse
import ctypes
import ctypes.util
import json
import hashlib
from pathlib import Path
import resource
import subprocess
import tempfile
from rxcifr15_fixture import assignment, envelope, MEMLOCK_BUDGET

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--tester', required=True)
    ap.add_argument('--binary', required=True)
    ap.add_argument('--driver', required=True)
    ap.add_argument('--report', required=True)
    args = ap.parse_args()
    tester, binary, driver = (str(Path(p).resolve()) for p in (args.tester,args.binary,args.driver))
    checks = []
    def check(ok, name):
        assert ok, name
        checks.append(name)
        print('PASS: ' + name, flush=True)
    for mode in ('flags','two-pass','rng-eintr','rng-short','init-mlockall','init-madvise',
                 'init-prctl','init-setrlimit','alloc-mlock','alloc-madvise','limit',
                 'reallocation','array-exception','thread','thread-exception',
                 'randomx-allocator','jit-pages','jit-object'):
        result = subprocess.run([tester,mode],capture_output=True,text=True)
        check(result.returncode == 0, mode + ': ' + result.stderr.strip())
    for mode in ('rng-fail','rng-zero','rng-partial-fail'):
        result = subprocess.run([tester,mode],capture_output=True,text=True)
        check(result.returncode == 74 and result.stdout == 'ZEROED\n', mode + ': zero before fatal exit')
    libname = ctypes.util.find_library('argon2')
    if not libname:
        raise SystemExit('Teste independente requer libargon2 no sistema.')
    oracle = ctypes.CDLL(libname)
    oracle.argon2id_hash_raw.argtypes = [ctypes.c_uint32]*3 + [ctypes.c_void_p,ctypes.c_size_t]*3
    for memory, passes, lanes in ((65536,4,1),(65536,4,4),(131072,4,4)):
        key, salt = b'test-only-key', b'test-only-salt'
        out = ctypes.create_string_buffer(1280)
        hashed = hashlib.blake2b(key).digest()
        rc = oracle.argon2id_hash_raw(passes,memory,lanes,hashed,len(hashed),salt,len(salt),out,len(out))
        result = subprocess.check_output([driver,'kdf',str(memory),str(passes),str(lanes),'1280',key.hex(),salt.hex()],text=True)
        check(rc == 0 and bytes.fromhex(result.strip()) == out.raw,
              f'protected Argon2id vs independent libargon2: {memory} KiB, t={passes}, p={lanes}')
    with tempfile.TemporaryDirectory(prefix='rxc-hardening-') as temp:
        root = Path(temp)
        source=root/'chosen';source.write_bytes(bytes(range(256))*5)
        out=root/'key'
        result = subprocess.run([binary,'keygen','--in',str(source),'--out',str(out)],capture_output=True,text=True)
        check(result.returncode == 0 and out.read_bytes()==source.read_bytes() and out.stat().st_mode & 0o777 == 0o600,
              'complete chosen key imported with protection and mode 0600; API covered by entropy.py')
        def no_lock():
            resource.setrlimit(resource.RLIMIT_MEMLOCK,(0,0))
        out = root / 'must-not-exist'
        result = subprocess.run([binary,'keygen','--in',str(source),'--out',str(out)],capture_output=True,text=True,preexec_fn=no_lock)
        check(result.returncode != 0 and not out.exists(),'CLI refuses missing pinning before creating output')
        sample = root/'legacy.rxc'
        sample.write_bytes(b'RXCIFR09'+envelope()[8:])
        result = subprocess.run([binary,'info','--in',str(sample)],capture_output=True,text=True)
        check(result.returncode != 0,'legacy RXCIFR09 rejected')
        result = subprocess.run([binary,'--security-check'],capture_output=True,text=True)
        limit = resource.getrlimit(resource.RLIMIT_MEMLOCK)[0]
        if limit != resource.RLIM_INFINITY and limit < MEMLOCK_BUDGET:
            check(result.returncode != 0,'production memory budget correctly rejected by actual host limit')
            full = 'blocked by actual RLIMIT_MEMLOCK; no bypass, no reduced production costs'
            (root/'user.iv').write_bytes(assignment())
            (root/'synthetic.rxc').write_bytes(envelope())
            (root/'salt').write_bytes(bytes(1280))
            (root/'dummy.target').write_bytes(bytes(1280))
            target, ciphertext, opened = (root/name for name in ('target','sealed.rxc','opened'))
            result = subprocess.run([binary,'seal','--key',str(root/'key'),
                '--iv-user',str(root/'user.iv'),'--iv-state',str(root/'journal'),
                '--in',str(source),'--out',str(ciphertext),'--target-out',str(target),'--salt',str(root/'salt')],
                capture_output=True,text=True)
            check(result.returncode != 0 and not target.exists() and not ciphertext.exists(),
                  'real seal refuses full-cost allocation and publishes no target/ciphertext')
            result = subprocess.run([binary,'unlock','--key',str(root/'key'),
                '--target',str(root/'dummy.target'),'--in',str(root/'synthetic.rxc'),'--out',str(opened)],
                capture_output=True,text=True)
            check(result.returncode != 0 and not opened.exists(),
                  'real unlock refuses full-cost allocation and creates no plaintext')
        else:
            check(result.returncode == 0,'simultaneous full Argon2id/cache memory pinning and erasure')
            full = 'memory budget passed; execute pipeline.py for end-to-end crypto'
    report = {'version':'v0.17','checks':checks,'memlock':resource.getrlimit(resource.RLIMIT_MEMLOCK),
              'production_test':full,'fault_injection':'test executable only; production executable unchanged'}
    Path(args.report).write_text(json.dumps(report,indent=2)+'\n')
    print(f'PASS: {len(checks)} checks',flush=True)

if __name__ == '__main__':
    main()
