#include "salt_health.hpp"
#include "blake2/blake2.h"
#include <cstdio>
#include <stdexcept>

extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
namespace {
unsigned tests=0;
void check(bool p,const char* reason){if(!p)throw std::runtime_error(reason);++tests;}
template<class F> void rejected(F f,const char* reason){
    bool refused=false;try{f();}catch(const std::runtime_error&){refused=true;}check(refused,reason);
}
cifra::Salt pseudorandom(uint8_t domain){
    cifra::Salt out{};
    for(unsigned i=0;i<20;++i){
        uint8_t input[]={domain,uint8_t(i)};
        if(blake2b(out.data()+64*i,64,input,sizeof(input),nullptr,0))throw std::runtime_error("fixture BLAKE2b");
    }
    return out;
}
}
int main(){try{
    using namespace cifra;
    using namespace cifra::salt_health;
    rxsecure::require();
    const auto good=pseudorandom(1),different=pseudorandom(2);
    check(distribution(good)&&distribution(different),"healthy fixed vectors");
    Salt zero{},alternating{},bias{};
    alternating.fill(0xaa);bias.fill(0x0f);
    check(!distribution(zero)&&!distribution(alternating)&&!distribution(bias),"gross failures caught by frequency/runs/poker");
    check(correlated(zero,zero)&&!correlated(good,different),"correlated and independent inputs classified");
    Salt threshold{};
    for(unsigned i=0;i<4954;++i)threshold[i/8]|=1u<<(i%8);
    check(!correlated(zero,threshold),"binomial threshold just outside lower critical region");
    threshold[4953/8]^=1u<<(4953%8);
    check(correlated(zero,threshold),"exact lower p < .001 critical region");
    Monitor repeated;
    repeated.accept(good);
    rejected([&]{repeated.accept(good);},"repeated salt locks process monitor");
    rejected([&]{repeated.accept(different);},"subsequent healthy input does not clear latch");
    Monitor gross;
    rejected([&]{gross.accept(zero);},"candidate fails before acceptance");
    rejected([&]{gross.ensure_unlocked();},"failed first candidate stays locked");
    uint8_t os[64],cpu[32];
    for(unsigned i=0;i<64;++i)os[i]=i;
    for(unsigned i=0;i<32;++i)cpu[i]=100+i;
    rx_salt_validate_sources(os,cpu);
    auto conditioned=good;
    rx_salt_condition_and_check(conditioned.data());
    check(!equal(good.data(),conditioned.data(),good.size())&&distribution(conditioned),
          "production jitter and BLAKE2b produce validated new salt");
    rejected([&]{rx_salt_validate_sources(os,cpu);},"repeated raw blocks lock process monitor");
    rejected([&]{rx_salt_condition_and_check(conditioned.data());},"raw lock also refuses final conditioning");
    std::printf("PASS %u salt-health checks\n",tests);
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
