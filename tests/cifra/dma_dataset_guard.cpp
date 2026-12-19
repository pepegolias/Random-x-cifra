// Real portable initDataset loop and item implementation; synthetic zero cache.
// Linker wrappers below exist only in this focused test, never in production.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "dataset.hpp"
#include "superscalar.hpp"
#include "memory_pool.hpp"
#include "dma_watch.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <linux/netlink.h>

extern "C" void __real_rx_secure_wipe(void*,size_t);
namespace {
enum class Failure { none, socket, option, bind, preflight, poll };
Failure failure=Failure::none;
bool operation=false,tracking=false,bad_socket=false,bad_wipe=false;
pthread_t coordinator;
unsigned checks=0,scenarios=0,polls=0,local_polls=0,operation_polls=0;
unsigned sockets=0,closes=0,preflights=0,wipes=0,fail_at=0;
size_t requested_bytes=0;
uint32_t item_count=0;
uint8_t* output=nullptr;
std::vector<uint8_t> reference;
const int monitor_fd=279;
const size_t guard_size=64;
const uint8_t untouched=0xa5,before_marker=0xd3,after_marker=0xe7;
randomx_cache* test_cache=nullptr;
std::vector<uint8_t> saved_programs;
const std::string saved_key="synthetic-existing-dataset-cache-key";

void check(bool condition,const char* label) {
    ++checks;if(!condition)throw std::runtime_error(label);
}
void coordinator_only() {
    if(!pthread_equal(pthread_self(),coordinator))
        throw std::runtime_error("dataset checkpoint escaped coordinator");
}
bool repeated(const void* p,size_t n,uint8_t value) {
    const uint8_t* bytes=static_cast<const uint8_t*>(p);
    for(size_t i=0;i<n;++i)if(bytes[i]!=value)return false;
    return true;
}
bool cache_memory_zero() {
    static const uint8_t zeros[4096]={0};
    for(size_t at=0;at<randomx::CacheSize;at+=sizeof(zeros))
        if(std::memcmp(test_cache->memory+at,zeros,
                       std::min(sizeof(zeros),size_t(randomx::CacheSize)-at)))return false;
    return true;
}
void expected_item(uint32_t item,uint8_t* destination) {
    // Independent closed-form result: eight identity IMUL_RCP programs and
    // zero cache lines leave the specified initial registers unchanged.
    const uint64_t masks[8]={0,UINT64_C(9298411001130361340),UINT64_C(12065312585734608966),
        UINT64_C(9306329213124626780),UINT64_C(5281919268842080866),
        UINT64_C(10536153434571861004),UINT64_C(3398623926847679864),
        UINT64_C(9549104520008361294)};
    const uint64_t initial=(uint64_t(item)+1)*UINT64_C(6364136223846793005);
    for(unsigned r=0;r<8;++r) {
        const uint64_t value=initial^masks[r];
        for(unsigned b=0;b<8;++b)destination[8*r+b]=uint8_t(value>>(8*b));
    }
}
void poll(bool owner) {
    coordinator_only();
    ++polls;if(owner)++operation_polls;else ++local_polls;
    const size_t completed=std::min(size_t(item_count),size_t(polls-1)*64);
    const size_t prefix=completed*randomx::CacheLineSize;
    check(prefix<=requested_bytes,"checkpoint prefix is bounded by requested interval");
    check(prefix==0 || std::memcmp(output,reference.data(),prefix)==0,
          "real items before each checkpoint match independent reference");
    check(repeated(output+prefix,requested_bytes-prefix,untouched),
          "items beyond each checkpoint have not started");
    if(failure==Failure::poll && polls==fail_at)
        throw std::runtime_error("fixture dataset DMA event");
}
void scenario(Failure selected,bool owner,uint32_t start,uint32_t end,unsigned event=0) {
    failure=selected;operation=owner;fail_at=event;coordinator=pthread_self();
    polls=local_polls=operation_polls=sockets=closes=preflights=wipes=0;
    bad_socket=bad_wipe=false;
    item_count=end>start?end-start:0;
    requested_bytes=size_t(item_count)*randomx::CacheLineSize;
    std::vector<uint8_t> storage(requested_bytes+2*guard_size,untouched);
    std::fill(storage.begin(),storage.begin()+guard_size,before_marker);
    std::fill(storage.end()-guard_size,storage.end(),after_marker);
    output=storage.data()+guard_size;
    reference.assign(requested_bytes,0);
    for(uint32_t i=0;i<item_count;++i)expected_item(start+i,reference.data()+size_t(i)*randomx::CacheLineSize);
    tracking=true;
    bool threw=false;std::string error;
    try {randomx::initDataset(test_cache,output,start,end);}
    catch(const std::exception& ex){threw=true;error=ex.what();}
    tracking=false;
    const bool expect_failure=item_count && selected!=Failure::none;
    check(threw==expect_failure,"expected dataset success or failure");
    check(!bad_socket && !bad_wipe,"monitor and wipe use the expected resources and bounds");
    check(repeated(storage.data(),guard_size,before_marker) &&
          repeated(output+requested_bytes,guard_size,after_marker),"both neighboring range sentinels are preserved");
    check(cache_memory_zero(),"entire CacheSize input remains unchanged");
    check(std::memcmp(test_cache->programs.data(),saved_programs.data(),saved_programs.size())==0,
          "input programs are never invalidated by dataset failure");
    check(test_cache->reciprocalCache.size()==1 && test_cache->reciprocalCache[0]==1 &&
          test_cache->cacheKey.size()==saved_key.size() &&
          std::memcmp(test_cache->cacheKey.data(),saved_key.data(),saved_key.size())==0,
          "cache reciprocal and key state remain unchanged");
    if(!item_count) {
        check(polls==0 && sockets==0 && closes==0 && preflights==0 && wipes==0,
              "empty or inverted interval returns without any monitor, preflight or wipe");
    } else {
        if(owner) {
            check(sockets==0 && closes==0 && local_polls==0,"active Operation reuses its monitor");
            check(operation_polls==polls,"Operation receives all checkpoints");
        } else {
            check(sockets==1 && closes==(selected==Failure::socket?0U:1U),"local monitor closes exactly once when acquired");
            check(operation_polls==0 && local_polls==polls,"local observer receives all checkpoints");
        }
        const bool setup_failure=selected==Failure::socket || selected==Failure::option || selected==Failure::bind;
        check(preflights==(setup_failure?0U:1U),"preflight follows monitor subscription exactly once");
        if(expect_failure) {
            check(wipes==1 && repeated(output,requested_bytes,0),"failure wipes every requested byte exactly once");
            if(setup_failure)
                check(polls==0 && error=="DMA watch: setup failed","setup failure prevents all dataset calculation");
            else if(selected==Failure::preflight)
                check(polls==0 && error=="fixture dataset preflight failure","failed preflight prevents all dataset calculation");
            else
                check(polls==event && error=="fixture dataset DMA event","checkpoint rejection stops subsequent work");
        } else {
            check(wipes==0 && polls==1+(item_count+63)/64,"entry plus each 64-item block and final tail are checked once");
            check(std::memcmp(output,reference.data(),requested_bytes)==0,"real portable loop produces independently expected bytes");
        }
    }
    ++scenarios;
    std::printf("PASS dataset scenario=%u failure=%u operation=%u start=%u end=%u polls=%u\n",
                scenarios,unsigned(selected),unsigned(owner),start,end,polls);
}
}

extern "C" int __wrap_rx_security_init(){return 0;}
extern "C" const char* __wrap_rx_security_error(){return "fixture security failure";}
extern "C" void* __wrap_rx_secure_alloc(size_t n){void* p=std::malloc(n);if(!p)throw std::bad_alloc();return p;}
extern "C" void __wrap_rx_secure_free(void* p){std::free(p);}
extern "C" int __wrap_rx_dma_preflight(){coordinator_only();++preflights;return failure==Failure::preflight?1:0;}
extern "C" const char* __wrap_rx_dma_error_message(int){return "fixture dataset preflight failure";}
extern "C" rxargon::Operation* __wrap__ZN7rxargon9Operation7currentEv(){return operation?reinterpret_cast<rxargon::Operation*>(uintptr_t(1)):nullptr;}
extern "C" void __wrap__ZN7rxargon9Operation17check_current_dmaEv(){poll(true);}
extern "C" void __wrap__ZN10rxplatform8DmaWatch5checkEv(rxplatform::DmaWatch*){poll(false);}
extern "C" void __wrap_rx_secure_wipe(void* p,size_t n){
    if(tracking) {
        if(p!=output || n!=requested_bytes){bad_wipe=true;return;}
        ++wipes;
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
    static_assert(randomx::CacheLineSize==64,"fixture reference describes eight 64-bit registers");
    void* memory=mmap(nullptr,randomx::CacheSize,PROT_READ,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(memory==MAP_FAILED)return 2;
    int result=0;
    try {
        randomx_cache cache{};cache.memory=static_cast<uint8_t*>(memory);cache.jit=nullptr;
        std::memset(cache.programs.data(),0,sizeof(cache.programs));
        for(auto& program:cache.programs){
            program.setSize(1);program.setAddressRegister(0);
            program(0).opcode=static_cast<uint8_t>(randomx::SuperscalarInstructionType::IMUL_RCP);
            program(0).setImm32(0);
        }
        cache.reciprocalCache.push_back(1);cache.cacheKey.assign(saved_key.data(),saved_key.size());
        test_cache=&cache;saved_programs.resize(sizeof(cache.programs));
        std::memcpy(saved_programs.data(),cache.programs.data(),saved_programs.size());
        const uint32_t counts[]={0,1,63,64,65,128,129};
        for(bool owner:{false,true}) {
            for(uint32_t n:counts)scenario(Failure::none,owner,17,17+n);
            scenario(Failure::none,owner,0,65);
            scenario(Failure::none,owner,UINT32_MAX-129,UINT32_MAX);
            scenario(Failure::none,owner,31,7);
            // These modes must remain dormant for an empty/inverted range.
            scenario(Failure::preflight,owner,31,7);
            for(uint32_t n:counts)if(n)
                for(unsigned p=1;p<=1+(n+63)/64;++p)scenario(Failure::poll,owner,17,17+n,p);
            scenario(Failure::preflight,owner,17,146);
        }
        scenario(Failure::socket,false,17,146);scenario(Failure::option,false,17,146);
        scenario(Failure::bind,false,17,146);scenario(Failure::socket,false,0,0);
        std::printf("RESULT checks=%u scenarios=%u CacheSize=%u synthetic=true production_cost_KDF_executed=false\n",checks,scenarios,randomx::CacheSize);
        std::puts("Real portable initDatasetItem executed; no KDF, physical DMA or native ABI32 overflow validation.");
    } catch(const std::exception& error){
        std::fprintf(stderr,"FAIL after checks=%u scenarios=%u: %s\n",checks,scenarios,error.what());result=1;
    }
    tracking=false;test_cache=nullptr;munmap(memory,randomx::CacheSize);return result;
}

// CPU-only pool entry point shares this fixture's synthetic allocator.
extern "C" void* __wrap_rx_secure_alloc_secret(size_t n) { return __wrap_rx_secure_alloc(n); }
