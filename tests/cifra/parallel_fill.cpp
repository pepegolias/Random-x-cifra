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
    for(unsigned lanes:{1u,2u,3u,4u}){
        std::vector<block> parallel(16*lanes),reference(16*lanes);
        for(size_t i=0;i<parallel.size();++i)for(unsigned j=0;j<128;++j)parallel[i].v[j]=(i*128+j+5)*UINT64_C(0x9e3779b97f4a7c15);
        reference=parallel;argon2_instance_t test{};test.memory=parallel.data();test.version=ARGON2_VERSION_13;test.passes=4;
        test.memory_blocks=16*lanes;test.segment_length=4;test.lane_length=16;test.lanes=test.threads=lanes;test.type=Argon2_id;test.graph_profile=lanes==4;
        auto oracle=test;oracle.memory=reference.data();
        rxargon::fill_parallel(test);
        for(unsigned pass=0;pass<4;++pass){
            for(unsigned slice=0;slice<4;++slice)for(unsigned lane=0;lane<lanes;++lane)
                rx_argon2id_fill_segment_reference(&oracle,{pass,lane,uint8_t(slice),0});
            if(oracle.graph_profile)
                for(unsigned lane=lanes;lane-->0;)rxargon::mix_graph_lane(oracle,pass,lane);
        }
        check(std::memcmp(parallel.data(),reference.data(),parallel.size()*sizeof(block))==0,"parallel protected engine equals serial scalar oracle for four passes");
        test.memory_blocks++;rejects([&](){rxargon::fill_parallel(test);},"inconsistent matrix geometry refused");
    }
    {
        std::vector<block> physical(64),linear(64);
        argon2_instance_t perm{};perm.memory=physical.data();perm.memory_blocks=64;
        perm.lanes=perm.threads=4;perm.lane_length=16;perm.segment_length=4;
        perm.passes=4;perm.version=ARGON2_VERSION_13;perm.type=Argon2_id;
        perm.page_stride=5;perm.page_shift=11;perm.graph_profile=1;
        auto plain=perm;plain.page_stride=plain.page_shift=0;plain.memory=linear.data();
        for(uint32_t i=0;i<64;++i){
            linear[i].v[0]=uint64_t(i)*UINT64_C(0x9e3779b97f4a7c15);
            linear[i].v[127]=i+19;
            *rx_matrix_block(&perm,i)=linear[i];
        }
        check(rx_matrix_block(&perm,0)!=perm.memory,"permutation relocates logical zero");
        rxargon::fill_parallel(perm);rxargon::fill_parallel(plain);
        bool same=true;
        for(uint32_t i=0;i<64;++i)
            same&=std::memcmp(rx_matrix_block(&perm,i),&linear[i],sizeof(block))==0;
        check(same,"permuted physical layout preserves every logical matrix block");
        perm.page_stride=4;
        rejects([&](){rxargon::fill_parallel(perm);},"non-bijective page layout rejected");
    }
    {
        std::vector<block> matrix(32);
        argon2_instance_t t{};t.memory=matrix.data();t.memory_blocks=32;t.lanes=4;t.lane_length=8;
        t.segment_length=2;t.passes=4;t.type=Argon2_id;t.graph_profile=1;
        rxargon::mix_graph_lane(t,0,0);
        check(matrix[8].v[0]==UINT64_C(0x870b0d500f200336)&&matrix[8].v[127]==UINT64_C(0x18020e2b4a81b28b),
              "cross-lane mix matches independent Python BLAKE2b-long vector");
        check(matrix[7].v[0]==0&&matrix[16].v[0]==0,"mix touches only successor lane head");
        t.lanes=3;rejects([&](){rxargon::fill_parallel(t);},"graph refuses fewer than four lanes");
    }
    if(getrlimit(RLIMIT_MEMLOCK,&after))throw std::runtime_error("getrlimit");
    check(before.rlim_cur==after.rlim_cur&&before.rlim_max==after.rlim_max,"MEMLOCK limits unchanged");
    std::printf("PASS: %u checks; real protected threads, synthetic primitive blocks; no full KDF validation\n",checks);
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL: %s\n",e.what());return 1;}}
