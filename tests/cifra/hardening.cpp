// Real Linux VM checks and linker-only fault injection. Never linked into CLI.
#include "secure_memory.hpp"
#include "cifra.hpp"
#include "allocator.hpp"
#include "virtual_memory.h"
#include "jit_compiler_x86.hpp"
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>

static const char* fault="";
static void* watched=nullptr;
static size_t watched_size=0, random_count=0;
static unsigned random_calls=0, erasures=0, releases=0;
static bool seen_random=false;
static void check(bool ok,const char* what){if(!ok)throw std::runtime_error(what);}
static bool zero(const void* p,size_t n){
    auto* b=static_cast<const unsigned char*>(p);for(size_t i=0;i<n;++i)if(b[i])return false;return true;
}
extern "C" {
ssize_t __real_rx_direct_getrandom(void*,size_t,unsigned);
void __real_explicit_bzero(void*,size_t);
int __real_rx_direct_munmap(void*,size_t);
int __real_rx_direct_mlock(const void*,size_t);
int __real_rx_direct_mlockall(int);
int __real_rx_direct_madvise(void*,size_t,int);
int __real_prctl(int,...);
int __real_setrlimit(int,const struct rlimit*);

__attribute__((used,externally_visible)) ssize_t __wrap_rx_direct_getrandom(void* p,size_t n,unsigned flags){
    ++random_calls;
    if(!std::strcmp(fault,"rng-fail")){errno=EIO;return -1;}
    if(!std::strcmp(fault,"rng-zero"))return 0;
    if(!std::strcmp(fault,"rng-partial-fail")){
        if(random_calls==1){size_t m=std::min(size_t(7),n);std::memset(p,0xa7,m);return m;}
        errno=EIO;return -1;
    }
    if(!std::strcmp(fault,"rng-eintr")&&random_calls==1){errno=EINTR;return -1;}
    if(!std::strcmp(fault,"rng-short"))n=std::min(n,size_t(37));
    ssize_t result=__real_rx_direct_getrandom(p,n,flags);
    if(result>0&&watched&&erasures==0)random_count+=size_t(result);
    return result;
}
__attribute__((used,externally_visible)) void __wrap_explicit_bzero(void* p,size_t n){
    bool match=p==watched&&n==watched_size;
    if(match){seen_random=!zero(p,n);++erasures;}
    __real_explicit_bzero(p,n);
    if(match&&!zero(p,n))_exit(90);
    if(match&&(!std::strcmp(fault,"rng-fail")||!std::strcmp(fault,"rng-zero")||!std::strcmp(fault,"rng-partial-fail"))){
        ssize_t written=write(STDOUT_FILENO,"ZEROED\n",7);(void)written;
    }
}
__attribute__((used,externally_visible)) void __wrap___explicit_bzero_chk(void* p,size_t n,size_t available){
    if(n>available)_exit(92);
    __wrap_explicit_bzero(p,n);
}
__attribute__((used,externally_visible)) int __wrap_rx_direct_munmap(void* p,size_t n){
    if(watched&&uintptr_t(watched)>=uintptr_t(p)&&uintptr_t(watched)+watched_size<=uintptr_t(p)+n){
        if(!zero(p,n))_exit(91);
        ++releases;
    }
    return __real_rx_direct_munmap(p,n);
}
__attribute__((used,externally_visible)) int __wrap_rx_direct_mlock(const void* p,size_t n){
    if(!std::strcmp(fault,"mlock")){errno=EPERM;return -1;}return __real_rx_direct_mlock(p,n);
}
__attribute__((used,externally_visible)) int __wrap_rx_direct_mlockall(int flags){
    if(!std::strcmp(fault,"mlockall")){errno=EPERM;return -1;}return __real_rx_direct_mlockall(flags);
}
__attribute__((used,externally_visible)) int __wrap_rx_direct_madvise(void* p,size_t n,int advice){
    if(!std::strcmp(fault,"madvise")&&advice==MADV_DONTDUMP){errno=EINVAL;return -1;}
    return __real_rx_direct_madvise(p,n,advice);
}
__attribute__((used,externally_visible)) int __wrap_prctl(int option,...){
    if(!std::strcmp(fault,"prctl")){errno=EPERM;return -1;}
    if(option==PR_SET_THP_DISABLE || option==PR_SET_NO_NEW_PRIVS){
        va_list args;va_start(args,option);
        const unsigned long value=va_arg(args,unsigned long);
        va_end(args);
        return __real_prctl(option,value,0UL,0UL,0UL);
    }
    return __real_prctl(option,0,0,0,0);
}
__attribute__((used,externally_visible)) int __wrap_setrlimit(int resource,const struct rlimit* limit){
    if(!std::strcmp(fault,"setrlimit")){errno=EPERM;return -1;}
    return __real_setrlimit(resource,limit);
}
}

static bool protected_mapping(const void* pointer){
    FILE* f=std::fopen("/proc/self/smaps","r");if(!f)return false;
    char line[4096];unsigned long start,end;bool selected=false,ok=false;
    while(std::fgets(line,sizeof(line),f)){
        if(std::sscanf(line,"%lx-%lx",&start,&end)==2)
            selected=uintptr_t(pointer)>=start&&uintptr_t(pointer)<end;
        if(selected&&!std::strncmp(line,"VmFlags:",8)){
            ok=std::strstr(line," lo ")&&std::strstr(line," dd ");break;
        }
    }
    std::fclose(f);return ok;
}
static void watch(void* p,size_t n){
    watched=p;watched_size=n;random_count=0;random_calls=0;erasures=0;releases=0;seen_random=false;
}

int main(int argc,char** argv){try{
    check(argc==2,"mode required");const std::string mode=argv[1];
    if(mode=="init-mlockall"||mode=="init-madvise"||mode=="init-prctl"||mode=="init-setrlimit"){
        fault=argv[1]+5;check(rx_security_init()!=0,"initialization must reject protection failure");
        check(rx_secure_alloc(32)==nullptr,"failed initialization must stay failed");
    }else{
        rxsecure::require();
        if(mode=="flags"){
            void* p=rxsecure::allocate(4096);watch(p,4096);
            check(protected_mapping(p),"mapping must have both lo and dd flags");
            check(prctl(PR_GET_DUMPABLE,0,0,0,0)==0,"process remains dump-disabled");
            struct rlimit core{};check(!getrlimit(RLIMIT_CORE,&core)&&!core.rlim_cur&&!core.rlim_max,"core limits zero");
            std::memset(p,0x55,4096);rx_secure_free(p);
            check(random_count==4096&&erasures==1&&releases==1&&seen_random,"random then zero before unmap");
            watched=nullptr;
        }else if(mode=="two-pass"||mode=="rng-eintr"||mode=="rng-short"||mode=="rng-fail"||mode=="rng-zero"||mode=="rng-partial-fail"){
            unsigned char bytes[4096];std::memset(bytes,0x55,sizeof(bytes));watch(bytes,sizeof(bytes));fault=argv[1];
            rx_secure_wipe(bytes,sizeof(bytes));
            check(random_count==sizeof(bytes)&&erasures==1&&seen_random&&zero(bytes,sizeof(bytes)),"both complete passes must occur");
            if(mode=="rng-eintr"||mode=="rng-short")check(random_calls>1,"retry partial/EINTR");watched=nullptr;
        }else if(mode=="alloc-mlock"||mode=="alloc-madvise"){
            fault=argv[1]+6;check(rx_secure_alloc(4096)==nullptr,"no unprotected allocation fallback");
        }else if(mode=="limit"){
            struct rlimit limit{};check(!getrlimit(RLIMIT_MEMLOCK,&limit),"read limit");
            limit.rlim_cur=0;check(!setrlimit(RLIMIT_MEMLOCK,&limit),"lower limit");
            check(rx_secure_alloc(16*1024*1024)==nullptr,"real lock limit must reject allocation");
        }else if(mode=="reallocation"){
            rxsecure::Bytes bytes(4096,0x55);watch(bytes.data(),4096);
            bytes.reserve(16384);check(releases==1&&erasures==1&&random_count==4096,"old vector allocation erased during growth");
            watched=nullptr;check(bytes[0]==0x55&&protected_mapping(bytes.data()),"new buffer remains protected and correct");
        }else if(mode=="randomx-allocator"){
            void* p=randomx::AlignedAllocator<64>::allocMemory(8192);watch(p,8192);
            check(protected_mapping(p),"RandomX allocator protects its actual pages");
            std::memset(p,0x55,8192);randomx::AlignedAllocator<64>::freeMemory(p,8192);
            check(releases==1&&erasures==1&&random_count==8192,"RandomX allocator clears before release");watched=nullptr;
        }else if(mode=="jit-pages"){
            void* p=allocMemoryPages(4096);check(p!=nullptr,"JIT page allocation");watch(p,4096);
            check(protected_mapping(p),"JIT pages pinned and excluded from dumps");
            std::memset(p,0x55,4096);setPagesRX(p,4096);freePagedMemory(p,4096);
            check(releases==1&&erasures==1&&random_count==4096,"RX pages made writable and wiped before release");watched=nullptr;
        }else if(mode=="jit-object"){
            auto* jit=new randomx::JitCompilerX86();watch(jit->getCode(),64);
            check(protected_mapping(jit)&&protected_mapping(jit->getCode()),"actual JIT object and code protected");
            jit->enableExecution();delete jit;
            check(releases==1,"actual JIT code erased before release");watched=nullptr;
        }else if(mode=="array-exception"){
            static_assert(sizeof(cifra::Key)<=1024,"Key payload must be heap allocated");
            try{cifra::Key key;key.fill(0x55);watch(key.data(),4096);check(protected_mapping(key.data()),"large heap array protection");throw 5;}catch(int){}
            check(erasures==1&&random_count==4096&&seen_random&&releases==1,"large heap array erased on exception");watched=nullptr;
        }else if(mode=="kdk-a"||mode=="kdk-b"||mode=="kdk-error"){
            cifra::Key raw;raw.fill(0x39);rxsecure::Split kdk(1280);
            kdk.capture(raw.data(),raw.size());check(zero(raw.data(),raw.size()),"producer output immediately wiped");
            check(protected_mapping(kdk.share_a())&&protected_mapping(kdk.share_b()),"both shares protected");
            watch(const_cast<uint8_t*>(mode=="kdk-b"?kdk.share_b():kdk.share_a()),4096);
            bool caught=false;
            try{
                auto keys=rxsecure::partition_keys(std::move(kdk),nullptr,mode=="kdk-error"?1:0);
                check(keys.dek.size()==1280&&keys.mac.size()==32,"partition output sizes");
            }catch(const std::invalid_argument&){caught=true;}
            check(caught==(mode=="kdk-error"),"expected KDK error handling");
            check(kdk.size()==0&&erasures==1&&random_count==4096&&seen_random&&releases==1,"KDK wiped random->zero before returning, including errors");watched=nullptr;
        }else if(mode=="split-mask"){
            cifra::Key raw;for(size_t i=0;i<raw.size();++i)raw[i]=uint8_t(i);
            rxsecure::Split a(1280),b(1280);a.set(0,raw.data(),raw.size());b.set(0,raw.data(),raw.size());
            check(std::memcmp(a.share_a(),b.share_a(),1280)!=0,"independent CSPRNG masks");
            check(std::memcmp(a.share_b(),raw.data(),1280)!=0,"literal key not retained as a share");
            for(size_t i=0;i<1280;++i)check(uint8_t(a.share_a()[i]^a.share_b()[i])==raw[i],"shares reconstruct exact key");
        }else if(mode=="thread"||mode=="thread-exception"){
            bool ok=false;
            rxsecure::Thread thread([&](){
                unsigned char secret[4096];std::memset(secret,0x55,sizeof(secret));
                watch(secret,sizeof(secret));ok=protected_mapping(secret);
                if(mode=="thread-exception")throw std::runtime_error("synthetic worker error");
                __asm__ __volatile__("" : : "r"(secret) : "memory");
            });
            bool caught=false;try{thread.join();}catch(const std::runtime_error&){caught=true;}
            check(ok&&releases==1,"entire protected worker stack erased before release");
            check(caught==(mode=="thread-exception"),"worker exception propagated after cleanup");watched=nullptr;
        }else throw std::runtime_error("unknown mode");
    }
    std::cout<<"PASS: "<<mode<<'\n';return 0;
}catch(const std::exception& error){std::cerr<<"FAIL: "<<error.what()<<'\n';return 1;}}
