// Public synthetic blocks only: real AVX2 primitive against scalar oracle,
// cooperative cancellation boundaries and explicit stack-wipe instrumentation.
#include "argon2_core.h"
#include "secure_memory.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <vector>
extern "C" void rx_argon2id_fill_segment_avx2(const argon2_instance_t*,argon2_position_t);
extern "C" void rx_argon2id_fill_segment_reference(const argon2_instance_t*,argon2_position_t);
extern "C" void __real_rx_secure_wipe(void*,size_t);
namespace {
unsigned checks=0,scenarios=0,wipes=0;bool bad_wipe=false;
bool track=false;
void check(bool yes,const char* label){++checks;if(!yes)throw std::runtime_error(label);}
struct Cancellation {unsigned polls=0,fail_at=0;};
int poll(void* p){auto& c=*static_cast<Cancellation*>(p);return ++c.polls==c.fail_at;}
argon2_instance_t instance(std::vector<block>& memory,unsigned lanes,unsigned segment,unsigned passes,unsigned version){
    argon2_instance_t i{};i.memory=memory.data();i.version=version;i.passes=passes;
    i.memory_blocks=memory.size();i.segment_length=segment;i.lane_length=4*segment;
    i.lanes=i.threads=lanes;i.type=Argon2_id;return i;
}
void seed(std::vector<block>& b){for(size_t i=0;i<b.size();++i)for(unsigned j=0;j<128;++j)b[i].v[j]=(i*128+j+5)*UINT64_C(0x9e3779b97f4a7c15);}
void equivalence(unsigned lanes,unsigned segment,unsigned version){
    std::vector<block> a(lanes*4*segment);seed(a);auto b=a;
    auto x=instance(a,lanes,segment,4,version),y=instance(b,lanes,segment,4,version);
    Cancellation c;x.cancel_check=poll;x.cancel_context=&c;
    unsigned expected_polls=0;
    for(unsigned pass=0;pass<4;++pass)for(unsigned slice=0;slice<4;++slice)for(unsigned lane=0;lane<lanes;++lane){
        argon2_position_t p{pass,lane,static_cast<uint8_t>(slice),0};
        const unsigned blocks=segment-((pass==0&&slice==0)?2:0);
        expected_polls+=2+(blocks?((blocks-1)/64):0);
        track=true;rx_argon2id_fill_segment_avx2(&x,p);track=false;
        rx_argon2id_fill_segment_reference(&y,p);
        check(std::memcmp(a.data(),b.data(),a.size()*sizeof(block))==0,"AVX2 matrix equals scalar oracle after each segment");
    }
    check(c.polls==expected_polls,"all segment entry/bounded/final polls occur");
    check(!bad_wipe&&wipes>0,"explicit stack wipes end in zeros");++scenarios;
}
void cancellation(unsigned pass,unsigned slice,unsigned fail_at){
    const unsigned segment=196,lanes=1;
    std::vector<block> a(lanes*4*segment);seed(a);auto original=a,full=a;
    auto x=instance(a,lanes,segment,4,ARGON2_VERSION_13),y=instance(full,lanes,segment,4,ARGON2_VERSION_13);
    const unsigned start=(pass==0&&slice==0)?2:0;
    Cancellation c;c.fail_at=fail_at;x.cancel_check=poll;x.cancel_context=&c;
    argon2_position_t p{pass,0,static_cast<uint8_t>(slice),0};
    rx_argon2id_fill_segment_reference(&y,p);
    wipes=0;track=true;rx_argon2id_fill_segment_avx2(&x,p);track=false;
    const unsigned completed=std::min(segment-start,64*(fail_at-1));
    const unsigned begin=slice*segment+start,end=begin+completed;
    for(unsigned i=0;i<a.size();++i){
        const block& want=(i>=begin&&i<end)?full[i]:original[i];
        check(std::memcmp(&a[i],&want,sizeof(block))==0,"cancellation preserves exact completed prefix and untouched tail");
    }
    check(c.polls==fail_at,"no polling continues after cancellation");
    check(wipes>=3&&!bad_wipe,"address/input/zero stack blocks wiped even at entry rejection");++scenarios;
}
}
extern "C" void __wrap_rx_secure_wipe(void* p,size_t n){
    __real_rx_secure_wipe(p,n);
    if(track){++wipes;const auto* b=static_cast<const unsigned char*>(p);for(size_t i=0;i<n;++i)if(b[i])bad_wipe=true;}
}
int main(){try{
    __builtin_cpu_init();if(!__builtin_cpu_supports("avx2")){std::puts("SKIP: AVX2 unavailable");return 77;}
    for(unsigned lanes:{1u,2u,3u})for(unsigned segment:{4u,66u,196u})equivalence(lanes,segment,ARGON2_VERSION_13);
    equivalence(2,66,ARGON2_VERSION_10);
    for(unsigned fail=1;fail<=5;++fail){cancellation(0,0,fail);cancellation(0,1,fail);cancellation(1,3,fail);}
    std::printf("PASS %u checks across %u AVX2/oracle and cancellation scenarios; synthetic primitive blocks, no full KDF/hardware DMA claim\n",checks,scenarios);return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL after %u checks: %s\n",checks,e.what());return 1;}}
