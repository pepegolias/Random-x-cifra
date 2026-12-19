// Public dataset API lifecycle fixture. Callback dispatch is synthetic, not JIT.
// No production monitor, KDF or security policy is replaced outside this target.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "dataset.hpp"
#include "memory_pool.hpp"
#include "dma_watch.hpp"
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <linux/netlink.h>

extern "C" void __real_rx_secure_wipe(void*,size_t);
namespace {
enum class Failure { none,socket,option,bind,preflight,poll,callback };
enum class Invalid { none,dataset,cache,output,dispatch,uninitialized,jit_invalidated,start_end,start_over,max_start,count_over,max_count };
Failure failure=Failure::none;
bool operation=false,tracking=false,expect_invalid=false,bad_wipe=false,bad_socket=false,temp_zero=false;
pthread_t coordinator;
unsigned checks=0,scenarios=0,polls=0,callbacks=0,local_polls=0,owner_polls=0;
unsigned sockets=0,closes=0,preflights=0,range_wipes=0,temp_wipes=0,fail_at=0;
unsigned long range_start=0,range_count=0;
size_t range_bytes=0;
uint8_t* output=nullptr;
uint8_t* temporary=nullptr;
randomx_cache* cache_object=nullptr;
uint8_t* dataset_memory=nullptr;
std::vector<uint8_t> reference;
const unsigned char untouched=0xa5,left_guard=0xd3,right_guard=0xe7;
const size_t sentinel_size=64,temporary_size=256;
const int monitor_fd=379;
const std::string old_key="synthetic-existing-public-dataset-key";

void check(bool condition,const char* label){++checks;if(!condition)throw std::runtime_error(label);}
void coordinator_only(){if(!pthread_equal(pthread_self(),coordinator))throw std::runtime_error("API fixture escaped coordinator");}
bool repeated(const void* address,size_t n,uint8_t value){
    const uint8_t* p=static_cast<const uint8_t*>(address);
    for(size_t i=0;i<n;++i)if(p[i]!=value)return false;return true;
}
bool cache_zero(){
    static const uint8_t zeros[4096]={0};
    for(size_t at=0;at<randomx::CacheSize;at+=sizeof(zeros))
        if(std::memcmp(cache_object->memory+at,zeros,std::min(sizeof(zeros),size_t(randomx::CacheSize)-at)))return false;
    return true;
}
uint8_t pattern(uint64_t item,unsigned byte){return uint8_t(item*UINT64_C(0x9e37)+byte*21+(item>>8));}
unsigned expected_callbacks(){return unsigned((range_count+3)/4);}
void poll(bool owner){
    coordinator_only();check(!expect_invalid && range_count!=0,"invalid or empty request cannot poll");
    ++polls;if(owner)++owner_polls;else ++local_polls;
    const bool small=range_count<4;
    size_t published=0;
    if(polls>1){
        if(small){
            if(polls>=3)published=range_bytes;
            if(polls==2)check(temporary && temp_wipes==0,"small result stays private through postcallback check");
            if(polls==3)check(temp_wipes==1 && temp_zero,"temporary erased before final publication check");
        }else published=std::min<size_t>(size_t(callbacks)*4,range_count)*randomx::CacheLineSize;
    }
    check(published==0 || std::memcmp(output,reference.data(),published)==0,"published prefix matches callback pattern at checkpoint");
    check(repeated(output+published,range_bytes-published,untouched),"unpublished output remains untouched at checkpoint");
    if(failure==Failure::poll && polls==fail_at)throw std::runtime_error("fixture API DMA event");
}
void callback(randomx_cache* cache,uint8_t* destination,uint32_t begin,uint32_t end){
    coordinator_only();check(!expect_invalid && range_count!=0,"invalid or empty request cannot dispatch");
    ++callbacks;
    check(cache==cache_object && polls==callbacks,"callback follows the preceding approved checkpoint");
    const bool small=range_count<4;
    unsigned long expected_begin=range_start,expected_end;
    uint8_t* expected_output=output;
    if(small){
        expected_end=range_start+4;
        check(callbacks==1 && destination!=output,"small range uses separate 256-byte temporary");
        temporary=destination;
        check(repeated(output,range_bytes,untouched),"small output is untouched while callback executes");
    }else if(callbacks<=range_count/4){
        expected_begin=range_start+4*(callbacks-1);expected_end=expected_begin+4;
        expected_output=output+size_t(4*(callbacks-1))*randomx::CacheLineSize;
    }else{
        check(callbacks==expected_callbacks() && range_count%4!=0,"only final partial chunk uses overlapping tail");
        expected_begin=range_start+range_count-4;expected_end=range_start+range_count;
        expected_output=output+size_t(range_count-4)*randomx::CacheLineSize;
    }
    check(end>=begin && end-begin==4,"callback work bounded to four dataset items");
    check(begin==expected_begin && end==expected_end,"consecutive four-item chunks with final overlapping tail");
    if(!small)check(destination==expected_output,"callback destination matches public interval or overlapping tail");
    for(uint32_t item=begin;item<end;++item)
        for(unsigned b=0;b<randomx::CacheLineSize;++b)
            destination[size_t(item-begin)*randomx::CacheLineSize+b]=pattern(item,b);
    if(failure==Failure::callback && callbacks==fail_at)throw std::runtime_error("fixture API callback failure");
}
void scenario(Failure selected,bool owner,unsigned long start,unsigned long count,unsigned at=0,Invalid invalid=Invalid::none){
    failure=selected;operation=owner;fail_at=at;range_start=start;range_count=count;
    coordinator=pthread_self();polls=callbacks=local_polls=owner_polls=sockets=closes=preflights=range_wipes=temp_wipes=0;
    bad_wipe=bad_socket=temp_zero=false;temporary=nullptr;
    range_bytes=size_t(count)*randomx::CacheLineSize;
    output=dataset_memory+size_t(start)*randomx::CacheLineSize;
    std::memset(output-sentinel_size,left_guard,sentinel_size);
    std::memset(output,untouched,range_bytes);
    std::memset(output+range_bytes,right_guard,sentinel_size);
    reference.resize(range_bytes);
    for(unsigned long i=0;i<count;++i)for(unsigned b=0;b<randomx::CacheLineSize;++b)
        reference[size_t(i)*randomx::CacheLineSize+b]=pattern(start+i,b);
    cache_object->datasetInit=invalid==Invalid::dispatch?nullptr:callback;
    cache_object->programs[0].setSize(invalid==Invalid::uninitialized?0:1);
    cache_object->jitInvalidated=invalid==Invalid::jit_invalidated;
    std::vector<uint8_t> saved_programs(sizeof(cache_object->programs));
    std::memcpy(saved_programs.data(),cache_object->programs.data(),saved_programs.size());
    auto* expected_dispatch=cache_object->datasetInit;
    randomx_dataset dataset{};dataset.memory=invalid==Invalid::output?nullptr:dataset_memory;
    unsigned long api_start=start,api_count=count,total=randomx_dataset_item_count();
    if(invalid==Invalid::start_end)api_start=total;
    if(invalid==Invalid::start_over)api_start=total+1;
    if(invalid==Invalid::max_start)api_start=ULONG_MAX;
    if(invalid==Invalid::count_over)api_count=total-start+1;
    if(invalid==Invalid::max_count)api_count=ULONG_MAX;
    expect_invalid=invalid==Invalid::dataset || invalid==Invalid::cache || invalid>=Invalid::start_end ||
        (count && (invalid==Invalid::output || invalid==Invalid::dispatch || invalid==Invalid::uninitialized || invalid==Invalid::jit_invalidated));
    tracking=true;bool threw=false,invalid_exception=false;std::string error;
    try{randomx_init_dataset(invalid==Invalid::dataset?nullptr:&dataset,
            invalid==Invalid::cache?nullptr:cache_object,api_start,api_count);}
    catch(const std::invalid_argument& e){threw=true;invalid_exception=true;error=e.what();}
    catch(const std::exception& e){threw=true;error=e.what();}
    tracking=false;
    const bool fails=expect_invalid || (count && selected!=Failure::none);
    check(threw==fails,"expected API success or rejection");
    check(!bad_socket && !bad_wipe,"resource and cleanup boundaries are respected");
    check(repeated(output-sentinel_size,sentinel_size,left_guard) && repeated(output+range_bytes,sentinel_size,right_guard),"neighboring dataset ranges preserved");
    check(cache_zero() && std::memcmp(cache_object->programs.data(),saved_programs.data(),saved_programs.size())==0,
          "cache memory and programs preserved");
    check(cache_object->datasetInit==expected_dispatch && cache_object->reciprocalCache.size()==1 && cache_object->reciprocalCache[0]==1 &&
          cache_object->cacheKey.size()==old_key.size() && std::memcmp(cache_object->cacheKey.data(),old_key.data(),old_key.size())==0,
          "cache dispatch, reciprocals and key preserved");
    if(expect_invalid || !count){
        check(sockets==0 && closes==0 && preflights==0 && polls==0 && callbacks==0 && range_wipes==0 && temp_wipes==0,
              "invalid/empty request performs no monitor, callback or cleanup work");
        check(repeated(output,range_bytes,untouched),"invalid/empty request never writes output");
        if(expect_invalid)check(invalid_exception,"invalid pointers/ranges/state throw invalid_argument");
    }else{
        if(owner)check(sockets==0 && closes==0 && local_polls==0 && owner_polls==polls,"Operation monitor reused");
        else check(sockets==1 && closes==(selected==Failure::socket?0U:1U) && owner_polls==0 && local_polls==polls,"local subscription is scoped to API call");
        const bool setup=selected==Failure::socket || selected==Failure::option || selected==Failure::bind;
        check(preflights==(setup?0U:1U),"subscription precedes one current preflight");
        check(temp_wipes==(temporary?1U:0U) && (!temporary || temp_zero),"temporary is completely erased before return or propagation");
        if(fails){
            check(range_wipes==1 && repeated(output,range_bytes,0),"failure erases the complete public interval including completed prefix");
            if(setup)check(polls==0 && callbacks==0 && error=="DMA watch: setup failed","setup failure stops dispatch");
            else if(selected==Failure::preflight)check(polls==0 && callbacks==0 && error=="fixture API preflight failure","preflight failure stops dispatch");
            else if(selected==Failure::poll)check(polls==at && callbacks==std::min(at-1,expected_callbacks()) && error=="fixture API DMA event","checkpoint failure stops subsequent callbacks/publication");
            else check(callbacks==at && polls==at && error=="fixture API callback failure","callback exception stops later work");
        }else{
            check(callbacks==expected_callbacks() && polls==2+callbacks,"API enforces bounded callback count and all publication checkpoints");
            check(range_wipes==0 && std::memcmp(output,reference.data(),range_bytes)==0,"successful API copies precisely the requested callback results");
        }
    }
    ++scenarios;
    std::printf("PASS API scenario=%u failure=%u operation=%u start=%lu count=%lu at=%u invalid=%u polls=%u callbacks=%u\n",
                scenarios,unsigned(selected),unsigned(owner),start,count,at,unsigned(invalid),polls,callbacks);
}
}

extern "C" int __wrap_rx_security_init(){return 0;}
extern "C" const char* __wrap_rx_security_error(){return "fixture security failure";}
extern "C" void* __wrap_rx_secure_alloc(size_t n){void* p=std::malloc(n);if(!p)throw std::bad_alloc();return p;}
extern "C" void __wrap_rx_secure_free(void* p){std::free(p);}
extern "C" int __wrap_rx_dma_preflight(){coordinator_only();++preflights;return failure==Failure::preflight?1:0;}
extern "C" const char* __wrap_rx_dma_error_message(int){return "fixture API preflight failure";}
extern "C" rxargon::Operation* __wrap__ZN7rxargon9Operation7currentEv(){return operation?reinterpret_cast<rxargon::Operation*>(uintptr_t(1)):nullptr;}
extern "C" void __wrap__ZN7rxargon9Operation17check_current_dmaEv(){poll(true);}
extern "C" void __wrap__ZN10rxplatform8DmaWatch5checkEv(rxplatform::DmaWatch*){poll(false);}
extern "C" void __wrap_rx_secure_wipe(void* p,size_t n){
    if(tracking){
        if(expect_invalid){bad_wipe=true;return;}
        if(p==temporary && temporary){
            ++temp_wipes;if(n!=temporary_size){bad_wipe=true;return;}
            __real_rx_secure_wipe(p,n);temp_zero=repeated(p,n,0);return;
        }
        if(p==output){
            ++range_wipes;
            if(n!=range_bytes || (temporary && (temp_wipes!=1 || !temp_zero))){bad_wipe=true;return;}
        }else{bad_wipe=true;return;}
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
    static_assert(randomx::CacheLineSize==64,"fixture temporary and item layout");
    const size_t dataset_bytes=size_t(randomx_dataset_item_count())*randomx::CacheLineSize;
    void* dataset_region=mmap(nullptr,dataset_bytes+2*sentinel_size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(dataset_region==MAP_FAILED)return 2;
    void* cache_region=mmap(nullptr,randomx::CacheSize,PROT_READ,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(cache_region==MAP_FAILED){munmap(dataset_region,dataset_bytes+2*sentinel_size);return 2;}
    dataset_memory=static_cast<uint8_t*>(dataset_region)+sentinel_size;
    int result=0;
    try{
        randomx_cache cache{};cache.memory=static_cast<uint8_t*>(cache_region);cache.jit=nullptr;
        std::memset(cache.programs.data(),0,sizeof(cache.programs));cache.programs[0].setSize(1);
        cache.reciprocalCache.push_back(1);cache.cacheKey.assign(old_key.data(),old_key.size());cache_object=&cache;
        for(bool owner:{false,true}){
            for(unsigned long n:{0UL,1UL,2UL,3UL,4UL,5UL,6UL,7UL,8UL,9UL,16UL,17UL,64UL,65UL})scenario(Failure::none,owner,17,n);
            scenario(Failure::none,owner,0,3);
            scenario(Failure::none,owner,randomx_dataset_item_count()-1,1);
            scenario(Failure::none,owner,randomx_dataset_item_count()-65,65);
            for(unsigned long n:{1UL,2UL,3UL,4UL,5UL,6UL,7UL,8UL,9UL,17UL,65UL}){
                unsigned calls=unsigned((n+3)/4);
                for(unsigned p=1;p<=2+calls;++p)scenario(Failure::poll,owner,17,n,p);
                for(unsigned c=1;c<=calls;++c)scenario(Failure::callback,owner,17,n,c);
            }
            scenario(Failure::preflight,owner,17,3);scenario(Failure::preflight,owner,17,5);
            for(Invalid invalid:{Invalid::dataset,Invalid::cache,Invalid::output,Invalid::dispatch,Invalid::uninitialized,Invalid::jit_invalidated,
                                 Invalid::start_end,Invalid::start_over,Invalid::max_start,Invalid::count_over,Invalid::max_count})
                scenario(Failure::none,owner,17,5,0,invalid);
            for(Invalid invalid:{Invalid::dataset,Invalid::cache,Invalid::output,Invalid::dispatch,Invalid::uninitialized,Invalid::jit_invalidated,Invalid::start_end})
                scenario(Failure::none,owner,17,0,0,invalid);
        }
        for(Failure setup:{Failure::socket,Failure::option,Failure::bind}){
            scenario(setup,false,17,3);scenario(setup,false,17,5);
        }
        scenario(Failure::socket,false,17,0);
        std::printf("RESULT checks=%u scenarios=%u synthetic=true production_cost_KDF_executed=false real_JIT_executed=false\n",checks,scenarios);
        std::puts("Public API and callback dispatch tested; no real JIT, DMA hardware, native ABI32 overflow or CLI publication validation.");
    }catch(const std::exception& error){std::fprintf(stderr,"FAIL after checks=%u scenarios=%u: %s\n",checks,scenarios,error.what());result=1;}
    tracking=false;cache_object=nullptr;munmap(cache_region,randomx::CacheSize);munmap(dataset_region,dataset_bytes+2*sentinel_size);return result;
}

// CPU-only pool entry point shares this fixture's synthetic allocator.
extern "C" void* __wrap_rx_secure_alloc_secret(size_t n) { return __wrap_rx_secure_alloc(n); }
