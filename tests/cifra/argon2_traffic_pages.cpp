#include "argon2_traffic_pages.hpp"
#include "argon2_ksm.hpp"
#include "secure_memory.hpp"
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <sys/mman.h>

namespace {
unsigned count=0,calls=0,fail_at=0;
void check(bool ok,const char* why){if(!ok)throw std::runtime_error(why);++count;}
std::set<std::string> flags(void* ptr){
    std::ifstream smaps("/proc/self/smaps");
    std::string line;bool found=false;
    while(std::getline(smaps,line)){
        unsigned long l=0,r=0;
        if(std::sscanf(line.c_str(),"%lx-%lx",&l,&r)==2)
            found=l<=reinterpret_cast<uintptr_t>(ptr)&&reinterpret_cast<uintptr_t>(ptr)<r;
        if(found&&line.compare(0,8,"VmFlags:")==0){
            std::istringstream words(line.substr(8));std::set<std::string> bits;
            std::string flag;while(words>>flag)bits.insert(flag);return bits;
        }
    }
    return {};
}
}
extern "C" void* __real_mremap(void*,size_t,size_t,int,...);
extern "C" void* __wrap_mremap(void* source,size_t old,size_t n,int flags,...){
    va_list args;va_start(args,flags);void* dest=va_arg(args,void*);va_end(args);
    check(old==4096&&n==4096&&flags==(MREMAP_MAYMOVE|MREMAP_FIXED)&&dest!=source,
          "mremap only relocates a dedicated 4 KiB public page");
    if(++calls==fail_at){errno=ENOMEM;return MAP_FAILED;}
    return __real_mremap(source,old,n,flags,dest);
}
int main(){try{
    rxsecure::require();rxargon::TrafficPages region;region.refresh(4);
    std::set<void*> live;
    uint64_t* previous[8];
    for(unsigned i=0;i<8;++i){
        previous[i]=region.data()[i];
        check(live.insert(previous[i]).second,"unique installed page");
        const auto state=flags(previous[i]);
        check(state.count("lo")&&state.count("dc")&&state.count("dd")&&state.count("nh")&&!state.count("mg"),
              "lock, DONTFORK, DONTDUMP and 4 KiB policy survive mremap");
        rxargon::ksm::probe_public_page(previous[i]);
        previous[i][0]=0xfeed+uint64_t(i);
    }
    check(rxargon::ksm::suspect_cow(5,7,0,0,60000),"slow write with new page faults is suspicious");
    check(!rxargon::ksm::suspect_cow(5,5,0,0,120000),"latency alone is not treated as CoW");
    check(rxargon::ksm::suspect_cow(5,5,0,1,1200),"major faults refuse even for a fast sample");
    fail_at=calls+3;
    bool denied=false;try{region.refresh(4);}catch(const std::runtime_error&){denied=true;}
    check(denied,"kernel error aborts the new generation");
    for(unsigned i=0;i<8;++i)
        check(region.data()[i]==previous[i]&&previous[i][0]==0xfeed+i,"failure preserves old generation until cleanup");
    fail_at=0;region.refresh(4);
    for(unsigned i=0;i<8;++i){
        check(!live.count(region.data()[i]),"new generation has a distinct virtual address");
        unsigned char resident=0;errno=0;
        check(mincore(previous[i],4096,&resident)<0&&errno==ENOMEM,"old generation was unmapped");
    }
    std::printf("PASS %u real mremap and rollback checks\n",count);return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
