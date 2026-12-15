#include "argon2id_schedule.hpp"
#include <cstdio>
#include <stdexcept>
using namespace rxargon::schedule;

int main(){try{
    uint32_t n=0;
    if(below(3,[&](){return n++?2u:UINT32_MAX;})!=2||n!=2)
        throw std::runtime_error("biased tail was not rejected");
    bool exhausted=false;
    try { (void)below(3,[](){return UINT32_MAX;}); }
    catch(const std::runtime_error&) { exhausted=true; }
    if(!exhausted)throw std::runtime_error("entropy failure did not stop");
    for(uint32_t lanes=1;lanes<=64;++lanes){
        const auto order=lane_order(lanes,[](){return 0u;});
        uint64_t seen=0;
        for(uint32_t i=0;i<lanes;++i){
            if(order[i]>=lanes||seen&(uint64_t(1)<<order[i]))
                throw std::runtime_error("missing or duplicate lane");
            seen|=uint64_t(1)<<order[i];
        }
        if(lanes>1&&order[0]==0)throw std::runtime_error("order never changed");
    }
    std::puts("PASS: unbiased sampler and complete permutations of 1 to 64 lanes");
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL: %s\n",e.what());return 1;}}
