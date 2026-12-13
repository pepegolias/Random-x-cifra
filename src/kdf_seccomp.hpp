// Linux syscall allowlist for Argon2id segment workers. BSD-3-Clause.
#ifndef RX_KDF_SECCOMP_HPP
#define RX_KDF_SECCOMP_HPP
#include "direct_syscalls.h"
#include <stdexcept>
#if RX_DIRECT_SYSCALL_ABI
#include <cstddef>
#include <cstdint>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace rxargon {
inline void restrict_kdf_worker() {
#if RX_DIRECT_SYSCALL_ABI && defined(SYS_seccomp) && defined(SECCOMP_RET_KILL_PROCESS)
#if defined(__x86_64__)
    constexpr unsigned abi=AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    constexpr unsigned abi=AUDIT_ARCH_AARCH64;
#endif
    constexpr unsigned arg0lo=offsetof(seccomp_data,args[0])+
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        4;
#else
        0;
#endif
#define RX_ALLOW(k) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##k,0,1), \
                    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    // An exact number match also excludes the x32 syscall-number flag.
    sock_filter rules[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,abi,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,nr)),
        RX_ALLOW(futex),
        RX_ALLOW(getrandom), // secure wipe, not an additional KDF entropy input
        RX_ALLOW(rt_sigprocmask), // pthread exit bookkeeping
        RX_ALLOW(rt_sigreturn),   // ordinary signal handling remains enabled
        RX_ALLOW(exit),
        RX_ALLOW(exit_group),
        // Fixed fatal diagnostics from secure_memory.c; no general write.
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_write,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,arg0lo),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,STDERR_FILENO,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS)
    };
#undef RX_ALLOW
    sock_fprog program={static_cast<unsigned short>(sizeof(rules)/sizeof(rules[0])),rules};
    if(rx_direct_syscall6(SYS_prctl,PR_GET_NO_NEW_PRIVS,0,0,0,0,0)!=1)
        throw std::runtime_error("NO_NEW_PRIVS ausente na thread Argon2id");
    uint32_t kill_process=SECCOMP_RET_KILL_PROCESS;
    if(rx_direct_syscall6(SYS_seccomp,SECCOMP_GET_ACTION_AVAIL,0,
                          reinterpret_cast<long>(&kill_process),0,0,0)!=0)
        throw std::runtime_error("Acao seccomp KILL_PROCESS indisponivel");
    if(rx_direct_syscall6(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,
                          reinterpret_cast<long>(&program),0,0,0)==0)return;
#endif
    throw std::runtime_error("Filtro seccomp obrigatorio da thread Argon2id indisponivel");
}
}
#endif
