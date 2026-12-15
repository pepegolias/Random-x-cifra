#include "platform_qualification.hpp"
#include "instance_entropy.hpp"
#include <algorithm>
#include <array>
#include <cpuid.h>
#include <immintrin.h>
#include <stdexcept>
#include <x86intrin.h>
namespace cifra { namespace platform {
namespace {
constexpr size_t Observations=33;
uint64_t stamp(unsigned& cpu){
    _mm_lfence();
    const uint64_t t=__rdtscp(&cpu);
    _mm_lfence();
    return t;
}
bool sample(uint64_t& delta){
    unsigned from=0,middle=0,cpuid_from=0,cpuid_to=0;
    const auto a=stamp(from);
    const auto b=stamp(middle);
    const auto c=stamp(cpuid_from);
    unsigned eax,ebx,ecx,edx;
    __cpuid_count(0,0,eax,ebx,ecx,edx);
    const auto d=stamp(cpuid_to);
    if(from!=middle||middle!=cpuid_from||cpuid_from!=cpuid_to||b<=a||c<b||d<=c)return false;
    const auto control=b-a,timed=d-c;
    delta=timed>control?timed-control:0;
    return true;
}
}
Status classify(bool hypervisor,int generation,const uint64_t* samples,size_t count){
    if(hypervisor||generation==1)return Status::AdvertisedGuest;
    if(generation!=0||!samples||count!=Observations)return Status::Inconclusive;
    std::array<uint64_t,Observations> copy{};
    std::copy_n(samples,copy.size(),copy.begin());
    std::sort(copy.begin(),copy.end());
    // A slow outlier is not evidence. This is a conservative admission
    // check, not a test for a specific VMM and not a proof of native silicon.
    if(copy[Observations/2]>=1800&&copy[Observations/4]>=1000)return Status::ClockAnomaly;
    return Status::Admitted;
}
Status inspect(){
    unsigned a=0,b=0,c=0,d=0;
    if(!__get_cpuid(1,&a,&b,&c,&d))return Status::Inconclusive;
    if(c&(1u<<31))return Status::AdvertisedGuest;
    std::array<uint8_t,RX_SALT_VM_ID_BYTES> generation{};
    const int gen=rx_salt_generation_id(generation.data());
    if(gen!=0)return classify(false,gen,nullptr,0);
    if(!__get_cpuid(0x80000001,&a,&b,&c,&d)||!(d&(1u<<27))||
       !__get_cpuid(0x80000007,&a,&b,&c,&d)||!(d&(1u<<8)))
        return Status::Inconclusive;
    std::array<uint64_t,Observations> samples{};
    size_t n=0;
    // Discard samples that span a migration or invalid time ordering.
    for(unsigned attempt=0;attempt<192&&n<samples.size();++attempt)
        if(sample(samples[n]))++n;
    return classify(false,gen,samples.data(),n);
}
const char* description(Status status) noexcept{
    switch(status){
      case Status::Admitted:return "Plataforma admitida pela triagem local; silicio nao atestado";
      case Status::AdvertisedGuest:return "Virtualizacao anunciada; operacao depende de atestacao SEV-SNP";
      case Status::ClockAnomaly:return "Anomalia persistente de temporizacao; operacao recusada";
      default:return "Evidencia de plataforma inconclusiva; operacao recusada";
    }
}
void require_native(){
    const auto result=inspect();
    if(result!=Status::Admitted)throw std::runtime_error(description(result));
}
}}
