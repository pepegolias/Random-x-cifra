#include "cet_runtime.hpp"
#include "secure_memory.hpp"
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
namespace {
volatile sig_atomic_t seen=0,on_alt=0;
uintptr_t lo=0,hi=0;
void handle(int){char value;auto address=reinterpret_cast<uintptr_t>(&value);on_alt=lo<=address&&address<hi;seen=1;}
void check(bool ok,const char* why){if(!ok)throw std::runtime_error(why);}
}
int main(){try{
    rxsecure::require();
    stack_t old{},current{};
    check(sigaltstack(nullptr,&old)==0,"initial signal stack");
    {
        cifra::cet::SignalStack alt;
        check(sigaltstack(nullptr,&current)==0&&!(current.ss_flags&SS_DISABLE),"registered protected stack");
        lo=reinterpret_cast<uintptr_t>(current.ss_sp);hi=lo+current.ss_size;
        cifra::cet::install_cancellation(handle);
        check(raise(SIGTERM)==0&&seen&&on_alt,"actual cancellation handler runs on alternate stack");
    }
    check(sigaltstack(nullptr,&current)==0&&((old.ss_flags&SS_DISABLE)==(current.ss_flags&SS_DISABLE)),"original stack restored");
    if(!cifra::cet::shadow_stack_active()){
        bool refused=false;
        try{cifra::cet::require_locked_shadow_stack();}catch(const std::runtime_error&){refused=true;}
        check(refused,"inactive shadow stack fails closed");
    }
    std::puts("PASS actual alternate signal stack and CET admission");
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
