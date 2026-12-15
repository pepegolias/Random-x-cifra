#include "cet_runtime.hpp"
#include "direct_syscalls.h"
#include "secure_memory.hpp"
#include <algorithm>
#include <stdexcept>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace cifra { namespace cet {
namespace {
constexpr long Status=0x5005, Lock=0x5003, Shstk=1; // Linux x86 arch_prctl UAPI
long status(unsigned long& bits){
    bits=0;
    return rx_direct_syscall6(SYS_arch_prctl,Status,reinterpret_cast<long>(&bits),0,0,0,0);
}
}
bool shadow_stack_active() noexcept{
    unsigned long bits=0;
    return status(bits)==0&&(bits&Shstk);
}
void require_locked_shadow_stack(){
    // Enablement must have happened in the compatible ELF startup code. Do not
    // toggle SHSTK inside a C frame which already has a normal return address.
    if(!shadow_stack_active())
        throw std::runtime_error("CET shadow stack inativa (verifique CPU, kernel e startup da glibc)");
    if(rx_direct_syscall6(SYS_arch_prctl,Lock,Shstk,0,0,0,0)||!shadow_stack_active())
        throw std::runtime_error("CET shadow stack nao permaneceu ativa e travada");
}
SignalStack::SignalStack(){
    const long page=sysconf(_SC_PAGESIZE), suggested=sysconf(_SC_SIGSTKSZ);
    if(page!=4096||suggested<1||suggested>1024*1024)
        throw std::runtime_error("Geometria da pilha de sinais indisponivel");
    page_=size_t(page);bytes_=std::max<size_t>(size_t(suggested),64*1024);
    bytes_=(bytes_+page_-1)/page_*page_;
    void* memory=rxsecure::allocate(bytes_+page_);
    if(rx_direct_mprotect(memory,page_,PROT_NONE)){
        rx_secure_free(memory);throw std::runtime_error("Guarda da pilha de sinais indisponivel");
    }
    stack_t requested{};
    requested.ss_sp=static_cast<char*>(memory)+page_;requested.ss_size=bytes_;
    if(sigaltstack(&requested,&previous_)){
        if(rx_direct_mprotect(memory,page_,PROT_READ|PROT_WRITE))rx_security_fatal("Guarda de sinais nao restaurada");
        rx_secure_free(memory);throw std::runtime_error("Pilha alternativa de sinais indisponivel");
    }
    mapping_=memory;
}
SignalStack::~SignalStack(){
    if(!mapping_)return;
    if(sigaltstack(&previous_,nullptr)||rx_direct_mprotect(mapping_,page_,PROT_READ|PROT_WRITE))
        rx_security_fatal("Nao foi possivel liberar pilha de sinais");
    rx_secure_free(mapping_);
}
void install_cancellation(void (*handler)(int)){
    for(int sig:{SIGINT,SIGTERM,SIGPWR}){
        struct sigaction act{};
        act.sa_handler=handler;act.sa_flags=SA_ONSTACK;
        if(sigemptyset(&act.sa_mask)||sigaction(sig,&act,nullptr))
            throw std::runtime_error("Handler de cancelamento indisponivel");
    }
}
}}
