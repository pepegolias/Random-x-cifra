#!/usr/bin/env python3
"""OS memory protection, cleanup ordering, fault injection, and CLI checks."""
import argparse
import ctypes
import ctypes.util
import json
from pathlib import Path
import resource
import subprocess
import tempfile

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
    oracle = ctypes.CDLL(ctypes.util.find_library('argon2'))
    oracle.argon2id_hash_raw.argtypes = [ctypes.c_uint32]*3 + [ctypes.c_void_p,ctypes.c_size_t]*3
    for memory, passes, lanes in ((32,1,1),(256,3,4),(1024,3,4)):
        key, salt = b'test-only-key', b'test-only-salt'
        out = ctypes.create_string_buffer(1280)
        rc = oracle.argon2id_hash_raw(passes,memory,lanes,key,len(key),salt,len(salt),out,len(out))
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
        fixtures = Path(__file__).resolve().parents[2] / 'examples-v9'
        sample = next(fixtures.glob('*.rxc'))
        result = subprocess.run([binary,'info','--in',str(sample)],capture_output=True,text=True)
        check(result.returncode != 0 and '10.0.0' in result.stderr,'legacy RXCIFR09 correctly requires migration')
        result = subprocess.run([binary,'--security-check'],capture_output=True,text=True)
        limit = resource.getrlimit(resource.RLIMIT_MEMLOCK)[0]
        if limit != resource.RLIM_INFINITY and limit < 1280*1024*1024:
            check(result.returncode != 0,'production memory budget correctly rejected by actual host limit')
            full = 'blocked by actual RLIMIT_MEMLOCK; no bypass, no reduced production costs'
            token=b'RXIV0010'+__import__('struct').pack('<III',20261005,1,7)+bytes(1024)
            (root/'user.iv').write_bytes(token)
            header=b'RXCIFR10'+__import__('struct').pack('<4IQ',10,1048576,3,4,0)+bytes(1312)+__import__('struct').pack('<4I',20261005,1,7,0)+bytes(1024)+bytes(32)
            (root/'synthetic.rxc').write_bytes(header)
            target, ciphertext, opened = (root/name for name in ('target','sealed.rxc','opened'))
            result = subprocess.run([binary,'seal','--key',str(fixtures/'chave-teste.bin'),
                '--iv-user',str(root/'user.iv'),'--iv-state',str(root/'journal'),
                '--in',str(fixtures/'original.bin'),'--out',str(ciphertext),'--target-out',str(target),'--salt',str(fixtures/'salt-teste.bin')],
                capture_output=True,text=True)
            check(result.returncode != 0 and not target.exists() and not ciphertext.exists(),
                  'real seal refuses full-cost allocation and publishes no target/ciphertext')
            result = subprocess.run([binary,'unlock','--key',str(fixtures/'chave-teste.bin'),
                '--target',str(fixtures/'target-teste.bin'),'--in',str(root/'synthetic.rxc'),'--out',str(opened)],
                capture_output=True,text=True)
            check(result.returncode != 0 and not opened.exists(),
                  'real unlock refuses full-cost allocation and creates no plaintext')
        else:
            check(result.returncode == 0,'simultaneous full Argon2id/cache memory pinning and erasure')
            full = 'memory budget passed; execute pipeline.py for end-to-end crypto'
    report = {'version':'10.0.0','checks':checks,'memlock':resource.getrlimit(resource.RLIMIT_MEMLOCK),
              'production_test':full,'fault_injection':'test executable only; production executable unchanged'}
    Path(args.report).write_text(json.dumps(report,indent=2)+'\n')
    print(f'PASS: {len(checks)} checks',flush=True)

if __name__ == '__main__':
    main()
