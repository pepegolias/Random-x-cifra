#include "cpu_entropy.hpp"
#if defined(__x86_64__)
#include <cpuid.h>
#include <mutex>
#include <map>
namespace {
bool draw(bool seeded,uint64_t& word){
    unsigned char carry;
    if(seeded)asm volatile("rdseed %0; setc %1":"=r"(word),"=qm"(carry)::"cc");
    else asm volatile("rdrand %0; setc %1":"=r"(word),"=qm"(carry)::"cc");
    return carry!=0;
}
uint64_t stamp(unsigned& aux){
    unsigned lo,hi;
    asm volatile("lfence; rdtscp; lfence":"=a"(lo),"=d"(hi),"=c"(aux)::"memory");
    return (uint64_t(hi)<<32)|lo;
}
}
#endif
bool rx_salt_cpu_sample(uint8_t seed[32],uint64_t stamps[2]){
#if defined(__x86_64__)
    unsigned a,b,c,d,ext_a,ext_b,ext_c,ext_d;
    if(!__get_cpuid(1,&a,&b,&c,&d) || !(d&(1u<<4)) ||
       !__get_cpuid(0x80000001,&ext_a,&ext_b,&ext_c,&ext_d) || !(ext_d&(1u<<27)))
        return false;
    const bool rdrand=(c&(1u<<30))!=0;
    const bool rdseed=__get_cpuid_count(7,0,&a,&b,&c,&d)&&(b&(1u<<18));
    if(!rdrand&&!rdseed)return false;
    static std::mutex serial;
    static std::map<unsigned,uint64_t> last;
    std::lock_guard<std::mutex> lock(serial);
    unsigned cpu=0,end_cpu=0;
    const uint64_t before=stamp(cpu);
    for(unsigned i=0;i<4;++i){
        uint64_t word=0;bool success=false;
        if(rdseed)for(unsigned retry=0;retry<10&&!success;++retry)success=draw(true,word);
        if(rdrand&&!success)for(unsigned retry=0;retry<10&&!success;++retry)success=draw(false,word);
        if(!success)return false;
        for(unsigned j=0;j<8;++j)seed[8*i+j]=uint8_t(word>>(8*j));
    }
    const uint64_t after=stamp(end_cpu);
    if(cpu!=end_cpu||after<=before)return false;
    const auto it=last.find(cpu);
    if(it!=last.end()&&before<=it->second)return false;
    last[cpu]=after;stamps[0]=before;stamps[1]=after;
    return true;
#else
    (void)seed;(void)stamps;return false;
#endif
}
