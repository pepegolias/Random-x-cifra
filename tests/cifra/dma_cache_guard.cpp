// Synthetic #38.R4 initCache lifecycle test. Real CacheSize mapping; no KDF.
// Every policy/fault override below is confined to this linker-wrapped binary.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "dataset.hpp"
#include "superscalar.hpp"
#include "argon2id_hash.hpp"
#include "memory_pool.hpp"
#include "dma_watch.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <unistd.h>

extern "C" void __real_rx_secure_wipe(void*,size_t);
namespace {
enum class Failure { none, socket, option, bind, poll, initialize, fill, program };
Failure failure=Failure::none;
bool operation=false,tracking=false;
pthread_t coordinator;
unsigned checks=0,scenarios=0,polls=0,local_polls=0,operation_polls=0;
unsigned sockets=0,closes=0,initializations=0,fills=0,programs=0,preflights=0;
unsigned fail_at=0,memory_wipes=0,program_wipes=0,key_wipes=0;
bool bad_wipe=false,bad_phase=false,bad_socket=false;
randomx_cache* current_cache=nullptr;
uint8_t* mapping=nullptr;
const int monitor_fd=179;
const unsigned program_count=RANDOMX_CACHE_ACCESSES,total_polls=4+2*program_count;
const size_t old_reciprocals=12,old_key_size=80;
const char supplied_key[]="synthetic-cache-input";

void check(bool condition,const char* label) {
    ++checks;if(!condition)throw std::runtime_error(label);
}
bool zero(const void* address,size_t size) {
    static const unsigned char zeros[4096]={0};
    const unsigned char* bytes=static_cast<const unsigned char*>(address);
    while(size) {
        const size_t count=size<sizeof(zeros)?size:sizeof(zeros);
        if(std::memcmp(bytes,zeros,count))return false;
        bytes+=count;size-=count;
    }
    return true;
}
void coordinator_only() {
    if(!pthread_equal(pthread_self(),coordinator))
        throw std::runtime_error("fixture phase or poll escaped coordinator");
}
void poll(bool owner) {
    coordinator_only();
    ++polls;if(owner)++operation_polls;else ++local_polls;
    if(failure==Failure::poll && polls==fail_at)
        throw std::runtime_error("fixture cache DMA event");
}
void scenario(Failure selected,bool with_operation,unsigned at) {
    failure=selected;operation=with_operation;fail_at=at;
    coordinator=pthread_self();polls=local_polls=operation_polls=0;
    sockets=closes=initializations=fills=programs=preflights=0;
    memory_wipes=program_wipes=key_wipes=0;
    bad_wipe=bad_phase=bad_socket=false;
    randomx_cache cache{};
    cache.memory=mapping;cache.jit=nullptr;
    std::memset(mapping,0xa5,randomx::CacheSize);
    std::memset(cache.programs.data(),0xa5,sizeof(cache.programs));
    for(auto& program:cache.programs)program.setSize(1);
    cache.reciprocalCache.reserve(16);
    cache.reciprocalCache.assign(old_reciprocals,UINT64_C(0x7171717171717171));
    cache.cacheKey.assign(old_key_size,'K');
    unsigned char* old_reciprocal_bytes=reinterpret_cast<unsigned char*>(cache.reciprocalCache.data());
    char* old_key_bytes=&cache.cacheKey[0];
    check(cache.isInitialized(),"fixture starts with a previously initialized cache");
    current_cache=&cache;tracking=true;
    bool threw=false;std::string message;
    try {randomx::initCache(&cache,supplied_key,sizeof(supplied_key)-1);}
    catch(const std::exception& error) {threw=true;message=error.what();}
    tracking=false;
    const bool expected_failure=selected!=Failure::none;
    check(threw==expected_failure,"expected initCache success or failure");
    check(preflights==1,"one admission preflight precedes monitor and phases");
    check(!bad_wipe && !bad_phase && !bad_socket,"fixture observed exact cleanup, geometry and setup");
    if(with_operation) {
        check(sockets==0 && closes==0 && local_polls==0,"Operation reuses existing monitor");
        check(operation_polls==polls,"all polls use Operation checkpoint");
    } else {
        check(sockets==1 && closes==(selected==Failure::socket?0U:1U),"local monitor descriptor lifecycle");
        check(operation_polls==0 && local_polls==polls,"all local polls use local monitor");
    }
    if(!expected_failure) {
        check(polls==total_polls && initializations==1 && fills==1 && programs==program_count,
              "entry, initialization, fill, per-program and final cadence");
        check(memory_wipes==0 && program_wipes==0 && key_wipes==0,"success does not invalidate new cache");
        check(mapping[0]==0x31 && mapping[randomx::CacheSize-1]==0x62,"synthetic phase output survives success");
        check(cache.isInitialized() && cache.reciprocalCache.size()==program_count,"generated programs and reciprocals published");
        for(unsigned i=0;i<program_count;++i)
            check(cache.programs[i].getSize()==1 && cache.programs[i](0).getImm32()==i,
                  "each reciprocal instruction receives its cache index");
        check(zero(old_reciprocal_bytes+program_count*sizeof(uint64_t),
                   (old_reciprocals-program_count)*sizeof(uint64_t)),"old reciprocal tail was erased before clear");
        check(cache.cacheKey.size()==old_key_size && cache.cacheKey[0]=='K',"initCache leaves cache-key publication to caller on success");
    } else {
        check(memory_wipes==1 && program_wipes==1 && key_wipes==1,"failure wipes whole cache, programs and old key");
        check(zero(mapping,randomx::CacheSize),"all CacheSize bytes are zero after failure");
        check(zero(cache.programs.data(),sizeof(cache.programs)) && !cache.isInitialized(),"old and partial programs are invalidated");
        check(cache.reciprocalCache.empty() && cache.cacheKey.empty(),"failure clears logical reciprocal and key state");
        check(zero(old_reciprocal_bytes,old_reciprocals*sizeof(uint64_t)),"old reciprocal bytes including shortened tail are zero");
        check(zero(old_key_bytes,old_key_size),"previous cache-key bytes are zero before logical clear");
        if(selected==Failure::socket || selected==Failure::option || selected==Failure::bind) {
            check(polls==0 && initializations==0 && fills==0 && programs==0,"setup failure prevents all cache work");
            check(message=="DMA watch: setup failed","setup diagnostic remains specific");
        } else if(selected==Failure::poll) {
            check(polls==at && message=="fixture cache DMA event","selected DMA failure propagates without more polls");
            check(initializations==(at>=2?1U:0U) && fills==(at>=3?1U:0U),"poll failure stops later initialization/fill phases");
            check(programs==(at>=4?(at-3)/2:0),"poll failure stops all subsequent programs");
        } else if(selected==Failure::initialize) {
            check(message=="fixture initialize failure" && polls==1 && initializations==1 && fills==0 && programs==0,
                  "initialize failure propagates before fill and generation");
        } else if(selected==Failure::fill) {
            check(message=="fixture fill failure" && polls==2 && initializations==1 && fills==1 && programs==0,
                  "fill failure prevents program generation");
        } else {
            check(message=="fixture superscalar failure" && polls==4+2*at && programs==at+1,
                  "generator failure stops remaining programs and final publication");
        }
    }
    current_cache=nullptr;++scenarios;
    std::printf("PASS cache scenario=%u mode=%u operation=%u at=%u polls=%u programs=%u\n",
                scenarios,unsigned(selected),unsigned(with_operation),at,polls,programs);
}
}

extern "C" int __wrap_rx_security_init(){return 0;}
extern "C" const char* __wrap_rx_security_error(){return "fixture security failure";}
extern "C" void* __wrap_rx_secure_alloc(size_t n){void* p=std::malloc(n);if(!p)throw std::bad_alloc();return p;}
extern "C" void __wrap_rx_secure_free(void* p){std::free(p);}
extern "C" int __wrap_rx_secure_protect(void*,size_t){return 0;}
extern "C" int __wrap_rx_dma_preflight(){coordinator_only();++preflights;return 0;}
extern "C" rxargon::Operation* __wrap__ZN7rxargon9Operation7currentEv(){return operation?reinterpret_cast<rxargon::Operation*>(uintptr_t(1)):nullptr;}
extern "C" void __wrap__ZN7rxargon9Operation17check_current_dmaEv(){poll(true);}
extern "C" void __wrap__ZN10rxplatform8DmaWatch5checkEv(rxplatform::DmaWatch*){poll(false);}
extern "C" void __wrap__ZN7rxargon16initialize_boundEP17Argon2_instance_tP14Argon2_Context(argon2_instance_t* inst,argon2_context* ctx){
    coordinator_only();++initializations;
    if(polls!=1 || inst->memory!=reinterpret_cast<block*>(mapping) ||
       ctx->m_cost!=RANDOMX_ARGON_MEMORY || ctx->t_cost!=RANDOMX_ARGON_ITERATIONS ||
       ctx->lanes!=RANDOMX_ARGON_LANES || ctx->threads!=ctx->lanes || inst->type!=Argon2_id)bad_phase=true;
    mapping[0]=0x31;
    if(failure==Failure::initialize)throw std::runtime_error("fixture initialize failure");
}
extern "C" void __wrap__ZN7rxargon13fill_parallelER17Argon2_instance_t(argon2_instance_t& inst){
    coordinator_only();++fills;
    if(polls!=2 || initializations!=1 || inst.memory!=reinterpret_cast<block*>(mapping))bad_phase=true;
    mapping[randomx::CacheSize-1]=0x62;
    if(failure==Failure::fill)throw std::runtime_error("fixture fill failure");
}
extern "C" void __wrap__ZN7randomx19generateSuperscalarERNS_18SuperscalarProgramERNS_15Argon2GeneratorE(randomx::SuperscalarProgram& program,randomx::Argon2Generator&){
    coordinator_only();const unsigned index=programs++;
    if(polls!=4+2*index || fills!=1 || &program!=&current_cache->programs[index])bad_phase=true;
    std::memset(&program,0,sizeof(program));program.setSize(1);
    program(0).opcode=static_cast<uint8_t>(randomx::SuperscalarInstructionType::IMUL_RCP);
    program(0).setImm32(3+2*index);
    if(failure==Failure::program && index==fail_at)throw std::runtime_error("fixture superscalar failure");
}
extern "C" void __wrap_rx_secure_wipe(void* p,size_t n){
    if(tracking && current_cache){
        if(p==mapping){++memory_wipes;if(n!=randomx::CacheSize)bad_wipe=true;n=n>randomx::CacheSize?randomx::CacheSize:n;}
        else if(p==current_cache->programs.data()){++program_wipes;if(n!=sizeof(current_cache->programs))bad_wipe=true;}
        else if(!current_cache->cacheKey.empty() && p==&current_cache->cacheKey[0]){++key_wipes;if(n!=current_cache->cacheKey.size())bad_wipe=true;}
        else if(p==current_cache->reciprocalCache.data() && n!=current_cache->reciprocalCache.size()*sizeof(uint64_t))bad_wipe=true;
    }
    __real_rx_secure_wipe(p,n);
}
extern "C" int __wrap_socket(int domain,int type,int protocol){
    ++sockets;if(domain!=AF_NETLINK || protocol!=NETLINK_KOBJECT_UEVENT || !(type&SOCK_CLOEXEC))bad_socket=true;
    if(failure==Failure::socket){errno=EPERM;return -1;}return monitor_fd;
}
extern "C" int __wrap_setsockopt(int fd,int,int,const void*,socklen_t){if(fd!=monitor_fd)bad_socket=true;if(failure==Failure::option){errno=EPERM;return -1;}return 0;}
extern "C" int __wrap_bind(int fd,const sockaddr*,socklen_t){if(fd!=monitor_fd)bad_socket=true;if(failure==Failure::bind){errno=EPERM;return -1;}return 0;}
extern "C" ssize_t __wrap_recvmsg(int,msghdr*,int){bad_socket=true;errno=EAGAIN;return -1;}
extern "C" int __wrap_close(int fd){if(fd!=monitor_fd)bad_socket=true;++closes;return 0;}

int main(){
    const long page_size=sysconf(_SC_PAGESIZE);
    if(page_size<=0)return 2;
    const size_t page=size_t(page_size),allocation=randomx::CacheSize+2*page;
    void* region=mmap(nullptr,allocation,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(region==MAP_FAILED)return 2;
    mapping=static_cast<uint8_t*>(region)+page;
    if(mprotect(mapping,randomx::CacheSize,PROT_READ|PROT_WRITE)){munmap(region,allocation);return 2;}
    int result=0;
    try{
        check(program_count<old_reciprocals,"fixture retains an old reciprocal tail beyond generated programs");
        for(bool owner:{false,true}){
            scenario(Failure::none,owner,0);
            for(unsigned p=1;p<=total_polls;++p)scenario(Failure::poll,owner,p);
            scenario(Failure::initialize,owner,0);scenario(Failure::fill,owner,0);
            scenario(Failure::program,owner,0);scenario(Failure::program,owner,program_count-1);
        }
        scenario(Failure::socket,false,0);scenario(Failure::option,false,0);scenario(Failure::bind,false,0);
        std::printf("RESULT checks=%u scenarios=%u CacheSize=%u synthetic=true production_cost_KDF_executed=false\n",checks,scenarios,randomx::CacheSize);
    }catch(const std::exception& error){std::fprintf(stderr,"FAIL after checks=%u scenarios=%u: %s\n",checks,scenarios,error.what());result=1;}
    tracking=false;current_cache=nullptr;munmap(region,allocation);return result;
}

// CPU-only pool entry point shares this fixture's synthetic allocator.
extern "C" void* __wrap_rx_secure_alloc_secret(size_t n) { return __wrap_rx_secure_alloc(n); }
