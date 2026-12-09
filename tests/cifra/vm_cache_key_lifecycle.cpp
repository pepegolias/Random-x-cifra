// Public VM cache API + actual secure allocator/wipe/unmap. Only the monitor,
// mlockall limit admission and explicit fault injection are test substitutes.
// No production KDF, JIT, secret key or physical DMA is used.
#include "randomx.h"
#include "dataset.hpp"
#include "virtual_machine.hpp"
#include "direct_syscalls.h"
#include "dma_watch.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>
#include <unistd.h>

namespace {
struct Allocation {
    void* payload;
    size_t requested;
    bool released;
    bool entire_mapping_zero;
    size_t mapped_bytes;
};
std::vector<Allocation> allocations;
unsigned checks=0,scenarios=0,polls=0,fail_poll=0;
bool fail_allocation=false,fail_set_cache=false;
void require(bool ok,const char* message) {
    ++checks;
    if(!ok) throw std::runtime_error(message);
}
size_t allocation_for(const void* p) {
    for(size_t i=allocations.size();i>0;--i)
        if(allocations[i-1].payload==p&&!allocations[i-1].released)return i-1;
    return size_t(-1);
}
bool no_pattern(const void* p,size_t n,const std::string& pattern) {
    const unsigned char* b=static_cast<const unsigned char*>(p);
    return pattern.empty() || std::search(b,b+n,pattern.begin(),pattern.end())==b+n;
}
void released_clean(size_t i,const char* reason) {
    require(i!=size_t(-1),"expected protected heap allocation recorded");
    if(!allocations[i].released) {
        const auto* bytes=static_cast<const unsigned char*>(allocations[i].payload);
        const size_t nonzero=static_cast<size_t>(std::count_if(bytes,bytes+allocations[i].requested,[](unsigned char c){return c!=0;}));
        std::fprintf(stderr,"UNRETIRED_MAPPING requested_bytes=%zu nonzero_bytes=%zu\n",allocations[i].requested,nonzero);
    }
    require(allocations[i].released,reason);
    require(allocations[i].entire_mapping_zero,"entire old mapping zero before actual munmap");
    require(allocations[i].mapped_bytes>=allocations[i].requested,"full allocation, including tail, observed");
}
struct VM final: randomx_vm {
    unsigned assignments=0;
    VM() {
        vmFlags=RANDOMX_FLAG_DEFAULT;datasetOffset=0;
        std::memset(&program,0,sizeof(program));std::memset(&reg,0,sizeof(reg));
        std::memset(&config,0,sizeof(config));std::memset(&mem,0,sizeof(mem));
        std::memset(tempHash,0,sizeof(tempHash));
    }
    void allocate()override{}
    void initScratchpad(void*)override{}
    void run(void*)override{}
    void getFinalResult(void*,size_t)override{}
    void hashAndFill(void*,size_t,uint64_t*)override{}
    void setCache(randomx_cache* cache)override {
        ++assignments;cachePtr=cache;mem.memory=cache->memory;
        if(fail_set_cache)throw std::runtime_error("injected setCache failure");
    }
    bool no_cache()const{return cachePtr==nullptr&&mem.memory==nullptr;}
};
struct Cache:randomx_cache {
    unsigned char storage[64];
    explicit Cache(const std::string& key) {
        memory=storage;programs[0].setSize(1);
        cacheKey.assign(key.data(),key.size());
    }
};
void reset_faults(){polls=fail_poll=0;fail_allocation=fail_set_cache=false;}
void seed(VM& vm,Cache& cache) {
    reset_faults();randomx_vm_set_cache(&vm,&cache);
    require(vm.cacheKey==cache.cacheKey,"initial API cache key");
    vm.setPipelineReady(true);reset_faults();
}

void long_short_revoke() {
    Cache first(std::string(511,'L')),next("tiny");VM vm;seed(vm,first);
    const size_t old=allocation_for(vm.cacheKey.data());
    randomx_vm_set_cache(&vm,&next);
    released_clean(old,"long generation retired during short replacement");
    require(vm.cacheKey==next.cacheKey&&!vm.isPipelineReady(),"new key published and pipeline reset");
    fail_poll=polls+1;bool failed=false;
    try{randomx_vm_set_cache(&vm,&next);}catch(const std::exception&){failed=true;}
    require(failed&&vm.isInvalidated()&&vm.cacheKey.empty()&&vm.no_cache(),"revocation invalidates new generation");
    require(no_pattern(&vm.cacheKey,sizeof(vm.cacheKey),"tiny"),"short-key inline bytes erased on revocation");
    ++scenarios;
}

void heap_shorter_revoke() {
    Cache first(std::string(8191,'A')),next(std::string(127,'B'));VM vm;seed(vm,first);
    const size_t old=allocation_for(vm.cacheKey.data());
    randomx_vm_set_cache(&vm,&next);
    released_clean(old,"long generation retired during shorter heap replacement");
    const size_t current=allocation_for(vm.cacheKey.data());
    require(current!=old,"new generation has separately tracked lifetime");
    fail_poll=polls+1;bool failed=false;
    try{randomx_vm_set_cache(&vm,&next);}catch(const std::exception&){failed=true;}
    require(failed&&vm.isInvalidated()&&vm.cacheKey.empty(),"heap-key revocation invalidates VM");
    released_clean(current,"current heap generation retired on revocation");
    ++scenarios;
}

void short_transitions() {
    const std::string short_marker="OLD_INLINE_12";
    Cache first(short_marker),small("X"),large(std::string(191,'N'));VM vm;seed(vm,first);
    randomx_vm_set_cache(&vm,&small);
    require(no_pattern(&vm.cacheKey,sizeof(vm.cacheKey),short_marker),"short-to-short does not retain old inline key");
    randomx_vm_set_cache(&vm,&large);
    require(vm.cacheKey==large.cacheKey,"short-to-long key copied intact");
    const size_t current=allocation_for(vm.cacheKey.data());
    vm.invalidate();released_clean(current,"direct invalidate retires heap key");
    require(vm.cacheKey.empty()&&vm.isInvalidated(),"direct invalidate is final");
    ++scenarios;
}

void empty_key() {
    Cache first(std::string(127,'E')),empty("");VM vm;seed(vm,first);
    const size_t old=allocation_for(vm.cacheKey.data());
    randomx_vm_set_cache(&vm,&empty);
    released_clean(old,"empty replacement retires old heap key");
    require(vm.cacheKey.empty()&&!vm.isInvalidated(),"initialized empty cache is valid");
    ++scenarios;
}

enum class Failure { first_poll, last_poll, assignment, allocation };
void failure(Failure kind) {
    Cache first(std::string(127,'F')),next(std::string(511,'G'));VM vm;seed(vm,first);
    const size_t old=allocation_for(vm.cacheKey.data());
    const size_t allocations_before=allocations.size();
    fail_poll=kind==Failure::first_poll?1:kind==Failure::last_poll?2:0;
    fail_set_cache=kind==Failure::assignment;
    fail_allocation=kind==Failure::allocation;
    bool failed=false;
    try{randomx_vm_set_cache(&vm,&next);}catch(const std::exception&){failed=true;}
    fail_allocation=false;fail_set_cache=false;
    require(failed&&vm.isInvalidated()&&!vm.isPipelineReady()&&vm.cacheKey.empty()&&vm.no_cache(),"failure wipes and invalidates cache state");
    released_clean(old,"failure retires old generation");
    for(size_t i=allocations_before;i<allocations.size();++i)
        released_clean(i,"failure retires any new generation");
    const unsigned before=vm.assignments;fail_poll=0;
    try{randomx_vm_set_cache(&vm,&next);}catch(const std::exception&){}
    require(vm.assignments==before,"revoked VM cannot receive another cache");
    ++scenarios;reset_faults();
}

void reuse_and_memory_change() {
    Cache first(std::string(127,'R')),same(std::string(127,'R'));VM vm;seed(vm,first);
    const size_t old=allocation_for(vm.cacheKey.data());
    const unsigned assigned=vm.assignments;
    randomx_vm_set_cache(&vm,&first);
    require(!allocations[old].released&&vm.assignments==assigned,"same key and same backing preserve current generation");
    randomx_vm_set_cache(&vm,&same);
    released_clean(old,"same key with new backing retires old generation");
    require(vm.cacheKey==same.cacheKey&&vm.assignments==assigned+1,"new backing assigned");
    ++scenarios;
}
}

namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){}
DmaWatch::~DmaWatch()noexcept{}
void DmaWatch::check(){if(++polls==fail_poll)throw std::runtime_error("injected DMA revocation");}
}
extern "C" {
int rx_dma_preflight(){return 0;}
const char* rx_dma_error_message(int){return "test preflight";}
int __wrap_rx_direct_mlockall(int){return 0;}
void* __real_rx_secure_alloc(size_t);
void* __wrap_rx_secure_alloc(size_t n) {
    if(fail_allocation){errno=ENOMEM;return nullptr;}
    void* p=__real_rx_secure_alloc(n);
    if(p)allocations.push_back({p,n,false,false,0});
    return p;
}
int __real_rx_direct_munmap(void*,size_t);
int __wrap_rx_direct_munmap(void* base,size_t length) {
    const size_t page=static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const size_t i=allocation_for(static_cast<unsigned char*>(base)+page);
    if(i!=size_t(-1)) {
        const auto* bytes=static_cast<const unsigned char*>(base);
        allocations[i].entire_mapping_zero=std::all_of(bytes,bytes+length,[](unsigned char c){return c==0;});
        allocations[i].mapped_bytes=length;
    }
    const int result=__real_rx_direct_munmap(base,length);
    if(i!=size_t(-1)&&!result)allocations[i].released=true;
    return result;
}
}
int main() {
    try {
        require(rx_security_init()==0,rx_security_error());
        long_short_revoke();heap_shorter_revoke();short_transitions();empty_key();
        for(Failure f:{Failure::first_poll,Failure::last_poll,Failure::assignment,Failure::allocation})failure(f);
        reuse_and_memory_change();
        for(size_t i=0;i<allocations.size();++i)released_clean(i,"all secure allocations released at test end");
        std::printf("VM_CACHE_KEY_RESULT checks=%u scenarios=%u allocations=%zu passed=true real_secure_allocator=true real_wipe=true simulated_dma=true production_KDF=false\n",checks,scenarios,allocations.size());
        return 0;
    }catch(const std::exception& e){std::fprintf(stderr,"FAIL checks=%u scenarios=%u: %s\n",checks,scenarios,e.what());return 1;}
}
