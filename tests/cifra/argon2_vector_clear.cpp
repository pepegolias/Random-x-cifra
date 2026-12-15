#include "argon2_vector_clear.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdint>
#include <stdexcept>
extern "C" int rx_test_vector_probe(int);
extern "C" int rx_test_dirty_xmm(void*);
int main(){try{
    __builtin_cpu_init();
    if(!__builtin_cpu_supports("avx2")){std::puts("SKIP AVX2 unavailable");return 77;}
    if(rx_test_vector_probe(0))throw std::runtime_error("YMM registers were not cleared");
    alignas(64) std::array<uint8_t,512> snapshot;
    snapshot.fill(0xa5);
    if(rx_test_dirty_xmm(snapshot.data())!=1||
       !std::all_of(snapshot.begin(),snapshot.end(),[](uint8_t v){return !v;}))
        throw std::runtime_error("dirty XMM missed or FXSAVE scratch not erased");
    rx_argon_vector_clear(0);
    if(rx_argon_vector_check_xmm(snapshot.data())||
       !std::all_of(snapshot.begin(),snapshot.end(),[](uint8_t v){return !v;}))
        throw std::runtime_error("clean XMM not admitted or scratch not erased");
    std::puts("PASS AVX2/YMM hardware probe and FXSAVE verification");
    if(__builtin_cpu_supports("avx512f")){
        if(rx_test_vector_probe(1))throw std::runtime_error("extended ZMM or K registers were not cleared");
        std::puts("PASS AVX-512 ZMM0–31 and K0–7 hardware probe");
    }else std::puts("SKIP AVX-512 unavailable in this environment");
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
