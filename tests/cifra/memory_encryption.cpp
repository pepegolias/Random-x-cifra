#include "memory_encryption.hpp"
#include "argon2_public_traffic.h"
#include <cstdio>
#include <set>
#include <stdexcept>
namespace {
unsigned cases=0;
void check(bool ok,const char* why){if(!ok)throw std::runtime_error(why);++cases;}
}
int main(){try{
 using namespace cifra::memenc;
 check(intel_tme_active(3,0),"locked active Intel TME");
 check(!intel_tme_active(2,0)&&!intel_tme_active(1,0),"unlocked or disabled Intel TME");
 check(!intel_tme_active(3|(1ULL<<31),0)&&!intel_tme_active(3,1ULL<<11),"bypass and exclusions fail closed");
 check(amd_kernel_flags("flags\t: avx2 sme clwb\nflags\t: sme avx2\n"),"SME in every kernel CPU record");
 check(!amd_kernel_flags("flags: avx2 smep\n")&&!amd_kernel_flags("flags: sme hypervisor\n")&&
       !amd_kernel_flags("flags: sme\nflags: avx2\n"),"support lookalikes, VM or partial status refused");
 const std::string boot="00112233-4455-6677-8899-aabbccddeeff\n",cpus="0-15,33\n";
 const std::string record="RXC-MEMENC-1\nintel-tme\n"+boot+cpus;
 check(match_intel_record(record,boot,cpus),"boot scoped evidence");
 check(!match_intel_record(record,boot,"0-15\n")&&!match_intel_record(record+"x",boot,cpus),"stale topology and extra data rejected");
 auto other=boot;other[0]='1';check(!match_intel_record(record,other,cpus),"earlier boot rejected");
 for(uint32_t phase:{0u,23u,63u,UINT32_MAX}){
     std::set<unsigned> offsets;
     for(unsigned i=0;i<64;++i){
         unsigned at=rx_traffic_offset(i,phase);
         check(at<512&&at%8==0,"decoy line out of page");
         offsets.insert(at);
     }
     check(offsets.size()==64,"exactly one visit per cache line");
 }
 check(rx_traffic_offset(0,0)==0&&rx_traffic_offset(1,0)==32*8&&rx_traffic_offset(2,0)==16*8,
       "van der Corput begins 0, 1/2, 1/4");
 std::printf("PASS %u memory qualification and public-traffic checks; no physical bus validation\n",cases);
 return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
