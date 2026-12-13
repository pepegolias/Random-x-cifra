// Tests only: substitute MEMLOCK calls without changing cryptographic verification.
#include "execution_integrity.hpp"
#include <cstddef>
#include <cstdio>
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
int main(){
    if(!cifra::integrity::verify_before_secret()){
        std::fputs("integridade do executavel nao verificada\n",stderr);return 74;
    }
    return 0;
}
