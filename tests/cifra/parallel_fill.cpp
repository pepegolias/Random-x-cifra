#include "argon2id_hash.hpp"
#include "argon2_core.h"
#include "secure_memory.hpp"
#include <vector>
#include <cstring>
#include <cstdio>
#include <stdexcept>
#include <sys/resource.h>
#include <sys/prctl.h>
extern "C" void rx_argon2id_fill_segment_reference(const argon2_instance_t*,argon2_position_t);
static unsigned checks=0;
static void check(bool ok,const char* name){if(!ok)throw std::runtime_error(name);++checks;std::printf("PASS %s\n",name);}
template<class F> static void rejects(F f,const char* name){bool no=false;try{f();}catch(const std::exception&){no=true;}check(no,name);}
int main(){try{
    // Separate process: an earlier std::thread may leave an 8 MiB cached stack.
    // No wrappers or reduced production costs: exercise the real protected fill
    // primitive over public synthetic blocks, not a production KDF/roundtrip.
    struct rlimit before{},after{};
    if(getrlimit(RLIMIT_MEMLOCK,&before))throw std::runtime_error("getrlimit");
    rxsecure::require();
    FILE* status=std::fopen("/proc/self/status","r");
    if(!status)throw std::runtime_error("proc status");
    char line[256];unsigned long locked=0;
    while(std::fgets(line,sizeof(line),status))if(std::sscanf(line,"VmLck: %lu kB",&locked)==1)break;
    std::fclose(status);
    check(locked>0,"real mlockall active, locked pages observed");
    check(prctl(PR_GET_DUMPABLE,0,0,0,0)==0,"core dumps remain disabled");
    std::printf("MEMLOCK soft=%llu hard=%llu bytes; VmLck=%lu KiB\n",(unsigned long long)before.rlim_cur,(unsigned long long)before.rlim_max,locked);
    for(unsigned lanes:{1u,2u,3u}){
        std::vector<block> parallel(16*lanes),reference(16*lanes);
        for(size_t i=0;i<parallel.size();++i)for(unsigned j=0;j<128;++j)parallel[i].v[j]=(i*128+j+5)*UINT64_C(0x9e3779b97f4a7c15);
        reference=parallel;argon2_instance_t test{};test.memory=parallel.data();test.version=ARGON2_VERSION_13;test.passes=4;
        test.memory_blocks=16*lanes;test.segment_length=4;test.lane_length=16;test.lanes=test.threads=lanes;test.type=Argon2_id;
        auto oracle=test;oracle.memory=reference.data();
        rxargon::fill_parallel(test);
        for(unsigned pass=0;pass<4;++pass)for(unsigned slice=0;slice<4;++slice)for(unsigned lane=0;lane<lanes;++lane)
            rx_argon2id_fill_segment_reference(&oracle,{pass,lane,uint8_t(slice),0});
        check(std::memcmp(parallel.data(),reference.data(),parallel.size()*sizeof(block))==0,"parallel protected engine equals serial scalar oracle for four passes");
        test.memory_blocks++;rejects([&](){rxargon::fill_parallel(test);},"inconsistent matrix geometry refused");
    }
    if(getrlimit(RLIMIT_MEMLOCK,&after))throw std::runtime_error("getrlimit");
    check(before.rlim_cur==after.rlim_cur&&before.rlim_max==after.rlim_max,"MEMLOCK limits unchanged");
    std::printf("PASS: %u checks; real protected threads, synthetic primitive blocks; no full KDF validation\n",checks);
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL: %s\n",e.what());return 1;}}
