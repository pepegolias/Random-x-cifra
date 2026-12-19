// Actual public hash APIs + base VM invalidation, with synthetic VM/KDF/monitor.
// This target does not execute generated JIT code, full Argon2 or physical DMA.
#include "randomx.h"
#include "virtual_machine.hpp"
#include "argon2id_hash.hpp"
#include "dma_watch.hpp"
#include "memory_pool.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>
#include <xmmintrin.h>

namespace {
enum class Api { hash, mask, first, next, last };
enum class Fault { none, poll, hash, run, final, setup, scratchpad };
Fault fault=Fault::none;
unsigned fail_at=0,polls=0,hashes=0,runs=0,finals=0,inits=0;
unsigned watch_live=0,watch_created=0,watch_destroyed=0,checks=0,scenarios=0;
unsigned wipes=0;
bool tracking=false;
void require(bool ok,const char* message){++checks;if(!ok)throw std::runtime_error(message);}
void injected(Fault here,unsigned number){if(fault==here && number==fail_at)throw std::runtime_error("injected VM fixture failure");}
bool all(const void* p,size_t n,unsigned char v){const auto* b=static_cast<const unsigned char*>(p);return std::all_of(b,b+n,[&](unsigned char x){return x==v;});}
void crypto_entry(){require(watch_live==1,"monitor spans crypto operation");require(polls>0,"crypto follows entry check");}
struct VM final: randomx_vm {
    std::vector<uint8_t> bytes;
    VM():bytes(randomx::ScratchpadSize,0xa7){
        scratchpad=bytes.data();vmFlags=RANDOMX_FLAG_DEFAULT;datasetOffset=0xa6;
        std::memset(&program,0xa1,sizeof(program));std::memset(&reg,0xa2,sizeof(reg));
        std::memset(&config,0xa3,sizeof(config));std::memset(&mem,0xa4,sizeof(mem));
        std::memset(tempHash,0xa5,sizeof(tempHash));cacheKey="synthetic-fixture-cache-key";
    }
    void allocate() override {}
    void initScratchpad(void*) override {crypto_entry();++inits;std::fill(bytes.begin(),bytes.end(),0x42);injected(Fault::scratchpad,inits);}
    void run(void*) override {crypto_entry();++runs;std::memset(&reg,int(runs),sizeof(reg));_MM_SET_ROUNDING_MODE(_MM_ROUND_UP);injected(Fault::run,runs);}
    void getFinalResult(void* out,size_t n) override {crypto_entry();++finals;std::memset(out,0x6a,n);injected(Fault::final,finals);}
    void hashAndFill(void* out,size_t n,uint64_t*) override {getFinalResult(out,n);std::fill(bytes.begin(),bytes.end(),0x43);}
    bool clean()const {return all(bytes.data(),bytes.size(),0)&&all(&program,sizeof(program),0)&&all(&reg,sizeof(reg),0)&&all(&config,sizeof(config),0)&&all(&mem,sizeof(mem),0)&&all(tempHash,sizeof(tempHash),0)&&cacheKey.empty()&&datasetOffset==0&&cachePtr==nullptr;}
};
const char* name(Api a){switch(a){case Api::hash:return "hash";case Api::mask:return "mask";case Api::first:return "first";case Api::next:return "next";case Api::last:return "last";}return "unknown";}
size_t output_size(Api a){return a==Api::first?0:(a==Api::mask?RANDOMX_MASK_SIZE:RANDOMX_HASH_SIZE);}
void invoke(Api a,VM& vm,void* output){
    static const uint8_t input[]={1,4,2,8,16};
    switch(a){case Api::hash:randomx_calculate_hash(&vm,input,sizeof(input),output);break;
    case Api::mask:randomx_calculate_mask(&vm,input,sizeof(input),output);break;
    case Api::first:randomx_calculate_hash_first(&vm,input,sizeof(input));break;
    case Api::next:randomx_calculate_hash_next(&vm,input,sizeof(input),output);break;
    case Api::last:randomx_calculate_hash_last(&vm,output);break;}
}
void reset_counts(){polls=hashes=runs=finals=inits=wipes=0;}
struct Counts {unsigned polls,hashes,runs,finals,inits;};
Counts scenario(Api api,Fault selected,unsigned at){
    require(watch_live==0,"previous monitor destroyed");
    fault=Fault::none;fail_at=0;watch_created=watch_destroyed=0;reset_counts();
    const unsigned initial_fp=_mm_getcsr();const unsigned desired_fp=(initial_fp&~_MM_ROUND_MASK)|_MM_ROUND_DOWN;
    Counts result{};
    {
        VM vm;
        if(api==Api::next||api==Api::last){invoke(Api::first,vm,nullptr);require(watch_created==1,"pipeline observer begins at first");}
        fault=selected;fail_at=at;reset_counts();
        std::vector<uint8_t> output(output_size(api)+32,0xd7);
        _mm_setcsr(desired_fp);bool failed=false;
        tracking=true;
        try{invoke(api,vm,output.data()+16);}catch(const std::exception&){failed=true;}
        tracking=false;
        require(_mm_getcsr()==desired_fp,"floating-point state restored on success and exception");
        require(failed==(selected!=Fault::none),"expected API outcome");
        require(all(output.data(),16,0xd7)&&all(output.data()+16+output_size(api),16,0xd7),"output sentinel boundaries preserved");
        result={polls,hashes,runs,finals,inits};
        if(failed){
            require(vm.isInvalidated(),"failed VM marked invalid");require(vm.clean(),"failed VM wipes every retained sensitive region");
            require(all(output.data()+16,output_size(api),0),"failure wipes complete output");
            if(selected==Fault::poll)require(polls==at,"no polls after injected event");
            if(selected==Fault::hash)require(hashes==at,"no KDF after first KDF failure");
            if(selected==Fault::run)require(runs==at,"no VM run after first run failure");
            const unsigned previous_hashes=hashes,previous_runs=runs;
            fault=Fault::none;bool rejected=false;
            // Api::first has no output and its scenario buffer has no room
            // for a hash. Reuse probes must satisfy the hash API's size even
            // when the invalid VM immediately rejects and wipes its output.
            std::array<uint8_t,RANDOMX_HASH_SIZE+32> reuse_output;
            reuse_output.fill(0xd7);
            try{invoke(Api::hash,vm,reuse_output.data()+16);}catch(const std::exception&){rejected=true;}
            require(rejected&&hashes==previous_hashes&&runs==previous_runs,"invalid VM rejects hash reuse without crypto");
            require(all(reuse_output.data(),16,0xd7)&&all(reuse_output.data()+16+RANDOMX_HASH_SIZE,16,0xd7),"reuse output sentinel boundaries preserved");
            require(all(reuse_output.data()+16,RANDOMX_HASH_SIZE,0),"rejected hash reuse wipes correctly sized output");
            rejected=false;try{invoke(Api::first,vm,nullptr);}catch(const std::exception&){rejected=true;}
            require(rejected&&vm.clean(),"invalid VM rejects pipeline restart");
        }else{
            require(!vm.isInvalidated(),"successful VM stays valid");
            require(all(output.data()+16,output_size(api),0x6a),"successful output matches synthetic finalizer");
            require(hashes==(api==Api::first?1U:(api==Api::last?unsigned(RANDOMX_PROGRAM_COUNT-1):unsigned(RANDOMX_PROGRAM_COUNT))),"unchanged number of KDF stages");
            require(runs==(api==Api::first?0U:unsigned(RANDOMX_PROGRAM_COUNT)),"unchanged number of VM programs");
            require(finals==(api==Api::first?0U:1U),"one finalization for output APIs");
            require(watch_created==1,"one persistent observer through pipeline stage");
        }
    }
    require(watch_live==0,"monitor released with VM");require(watch_destroyed==watch_created,"monitor lifetime balanced");
    _mm_setcsr(initial_fp);++scenarios;
    std::printf("PASS vm-api=%s fault=%u at=%u polls=%u hashes=%u runs=%u\n",name(api),unsigned(selected),at,result.polls,result.hashes,result.runs);
    return result;
}
void pipeline_preconditions(){
    for(Api a:{Api::next,Api::last}){
        fault=Fault::none;reset_counts();VM vm;std::array<uint8_t,RANDOMX_HASH_SIZE> out;out.fill(0xcc);bool failed=false;
        try{invoke(a,vm,out.data());}catch(const std::exception&){failed=true;}
        require(failed&&hashes==0&&runs==0,"next/last reject missing first without execution");++scenarios;
    }
    fault=Fault::none;reset_counts();
    {VM vm;std::array<uint8_t,RANDOMX_HASH_SIZE> out;invoke(Api::first,vm,nullptr);invoke(Api::next,vm,out.data());invoke(Api::next,vm,out.data());invoke(Api::last,vm,out.data());
    require(all(out.data(),out.size(),0x6a),"complete pipeline output");
    const unsigned before=hashes;bool failed=false;try{invoke(Api::last,vm,out.data());}catch(const std::exception&){failed=true;}
    require(failed&&hashes==before,"last consumes pipeline readiness");++scenarios;}
}
}

namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){if(fault==Fault::setup)throw std::runtime_error("injected watch setup failure");++watch_live;++watch_created;}
DmaWatch::~DmaWatch()noexcept{--watch_live;++watch_destroyed;}
void DmaWatch::check(){++polls;injected(Fault::poll,polls);}
}
namespace rxargon {
void hash(const char*,const void*,size_t,void* output,size_t n){crypto_entry();++hashes;std::memset(output,0x31,n);_MM_SET_ROUNDING_MODE(_MM_ROUND_UP);injected(Fault::hash,hashes);}
Operation* Operation::current(){return nullptr;}
void Operation::check_current_dma(){throw std::runtime_error("unexpected Operation monitor use in VM fixture");}
}
extern "C" {
int rx_dma_preflight(){return 0;}
const char* rx_dma_error_message(int){return "fixture preflight failure";}
int rx_security_init(){return 0;}
const char* rx_security_error(){return "fixture security failure";}
void* rx_secure_alloc(size_t n){return std::malloc(n);}
void rx_secure_free(void* p){std::free(p);}
int rx_secure_protect(void*,size_t){return 0;}
void rx_secure_wipe(void* p,size_t n){if(tracking)++wipes;volatile uint8_t* b=static_cast<volatile uint8_t*>(p);while(n--)*b++=0;}
}
int main(){
    try{
        for(Api api:{Api::hash,Api::mask,Api::first,Api::next,Api::last}){
            const Counts c=scenario(api,Fault::none,0);
            for(unsigned i=1;i<=c.polls;++i)scenario(api,Fault::poll,i);
            for(unsigned i=1;i<=c.hashes;++i)scenario(api,Fault::hash,i);
            for(unsigned i=1;i<=c.runs;++i)scenario(api,Fault::run,i);
            for(unsigned i=1;i<=c.finals;++i)scenario(api,Fault::final,i);
            for(unsigned i=1;i<=c.inits;++i)scenario(api,Fault::scratchpad,i);
            if(api!=Api::next&&api!=Api::last)scenario(api,Fault::setup,1);
        }
        pipeline_preconditions();
        std::printf("VM_API_RESULT checks=%u scenarios=%u passed=true\n",checks,scenarios);return 0;
    }catch(const std::exception& e){std::fprintf(stderr,"FAIL checks=%u scenarios=%u: %s\n",checks,scenarios,e.what());return 1;}
}
