#!/usr/bin/env python3
"""Compile production C components and execute ABI boundary tests under QEMU.
No claim of full application/physical-memory/alternate-kernel validation."""
import argparse,datetime,hashlib,json,os,subprocess
from pathlib import Path
ap=argparse.ArgumentParser();ap.add_argument('--aarch64-toolchain',type=Path);ap.add_argument('--i686-toolchain',type=Path);ap.add_argument('--qemu-dir',type=Path);ap.add_argument('--report',type=Path,required=True);opts=ap.parse_args()
root=Path.cwd();build=root/'build-secret-portability';build.mkdir(exist_ok=True)
report=opts.report
qemu=opts.qemu_dir
commands=[];summary=[]
def run(argv,env):
    r=subprocess.run([str(x) for x in argv],capture_output=True,text=True,env=env,timeout=60)
    commands.append(dict(argv=[str(x) for x in argv],exit=r.returncode,stdout=r.stdout,stderr=r.stderr))
    if r.returncode:raise RuntimeError(r.stderr[:1000])
    return r.stdout
try:
 for arch,prefix,tc in [
  ('x86_64',None,None),
  ('aarch64','aarch64-linux-gnu',opts.aarch64_toolchain),
  ('i686','i686-linux-gnu',opts.i686_toolchain)]:
    if prefix and (not tc or not qemu):
        summary.append(dict(architecture=arch,result='not_requested',full_application=False));continue
    out=build/arch;out.mkdir(exist_ok=True);env=os.environ.copy()
    if tc:
        gccroot=tc/('usr/lib/gcc-cross/'+prefix);gccdir=max((p for p in gccroot.iterdir() if p.is_dir()),key=lambda p:tuple(int(n) for n in p.name.split('.')));target=tc/('usr/'+prefix)
        flags=[tc/('usr/bin/'+prefix+'-gcc'),'-B'+str(gccdir)+'/', '-B'+str(target/'bin')+'/', '--sysroot='+str(tc),'-nostdinc','-isystem',gccdir/'include','-isystem',target/'include','-L'+str(target/'lib')]
        env['LD_LIBRARY_PATH']=str(tc/'usr/lib/x86_64-linux-gnu')
        execute=[qemu/('qemu-aarch64' if arch=='aarch64' else 'qemu-i386'),'-L',target]
    else: flags=['gcc'];execute=[]
    flags+=['-std=c99','-D_GNU_SOURCE','-O2','-Wall','-Wextra','-Werror','-fPIC','-fstack-protector-strong','-Isrc']
    for name in ['secure_memory','direct_syscalls','direct_syscall_raw']:
        run(flags+['-c','src/'+name+'.c','-o',out/(name+'.o')],env)
    for old in [False,True]:
        variant='oldheaders' if old else 'currentheaders';extra=[]
        if old:
            header=out/'old_syscalls.h';header.write_text('#include <sys/syscall.h>\n#undef SYS_memfd_secret\n#undef SYS_process_vm_readv\n');extra=['-include',header]
        executable=out/variant
        run(flags+extra+['tests/cifra/secret_syscalls.c','src/direct_syscalls.c','src/direct_syscall_raw.c','-Wl,--wrap=rx_direct_syscall6','-o',executable],env)
        stdout=run(execute+[executable],env)
        summary.append(dict(architecture=arch,variant=variant,result=stdout.strip(),full_application=False))
 status='passed'
except Exception as e:status='failed: '+str(e)
finally:
 data=dict(at=datetime.datetime.now(datetime.timezone.utc).isoformat(),status=status,summary=summary,commands=commands,source_hashes={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [Path('src/secure_memory.c'),Path('src/direct_syscalls.c'),Path('src/direct_syscalls.h'),Path('src/direct_syscall_raw.c'),Path('tests/cifra/secret_syscalls.c')]},limitations=['AArch64 and i686 execute through QEMU user emulation, not separate kernels.','Typed syscall argument/error tests use raw boundary substitution on LP64; i686 exercises libc fallback.','Complete hardened CLI still requires Linux x86_64, native 4 KiB pages and its mandatory AVX2/key-split backend.','No additional distro, native ARM64, full-cost KDF, physical DMA or host deployment validation.'])
 report.write_text(json.dumps(data,indent=2)+'\n');print(json.dumps(dict(status=status,summary=summary)))
 if status!='passed':raise SystemExit(1)
