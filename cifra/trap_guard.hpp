#pragma once
#include "direct_syscalls.h"
#include <signal.h>
#include <pthread.h>
#include <stdexcept>
#include <sys/syscall.h>
#include <unistd.h>

namespace cifra { namespace cet {
inline void filter_trap(int, siginfo_t* info, void*) noexcept {
    if (info && (info->si_code == SI_USER || info->si_code == SI_TKILL ||
                 info->si_code == SI_QUEUE)) return;
    // Never resume from a fault or unrecognized trap. exit_group is already
    // available to seccomp workers. No locks, logging, or teardown in handler.
    rx_direct_syscall6(SYS_exit_group,128+SIGTRAP,0,0,0,0,0);
    _exit(128+SIGTRAP);
}

inline void install_trap_guard() {
    struct sigaction act{};
    act.sa_sigaction=filter_trap;
    act.sa_flags=SA_SIGINFO|SA_ONSTACK|SA_RESTART;
    if(sigemptyset(&act.sa_mask)||sigaction(SIGTRAP,&act,nullptr))
        throw std::runtime_error("Filtro de SIGTRAP indisponivel");
    sigset_t trap;
    // The CLI runs this before starting the KDF threads, which inherit the
    // safe mask. Do not inherit a shell's blanket mask of hardware traps.
    if(sigemptyset(&trap)||sigaddset(&trap,SIGTRAP)||
       pthread_sigmask(SIG_UNBLOCK,&trap,nullptr))
        throw std::runtime_error("Nao foi possivel habilitar a entrega segura de SIGTRAP");
}
}}
