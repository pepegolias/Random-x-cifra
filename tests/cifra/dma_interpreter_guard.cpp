// Actual interpreted execution and public API failure path, with a synthetic
// dataset, KDF, DMA event source and observable wipe primitive. No production
// Argon2 execution, physical DMA validation or hardware-provider claim.
#include "vm_interpreted.hpp"
#include "argon2id_hash.hpp"
#include "memory_pool.hpp"
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <stdexcept>
#include <xmmintrin.h>

namespace {
unsigned checks=0,scenarios=0,polls=0,runs=0,reads=0,hashes=0;
unsigned native_wipes=0,native_exception_wipes=0,vector_wipes=0,vector_exception_wipes=0;
unsigned bytecode_wipes=0,bytecode_exception_wipes=0,live_watches=0;
unsigned fail_poll=0,fail_read=0;
bool execution_active=false,tracking=false;
uintptr_t object_begin=0,object_end=0;
void* native_address=nullptr;
void* bytecode_address=nullptr;
constexpr size_t bytecode_size=sizeof(randomx::InstructionByteCode)*RANDOMX_PROGRAM_MAX_SIZE;
void require(bool yes,const char* message){++checks;if(!yes)throw std::runtime_error(message);}
bool all_zero(const void* p,size_t n){const auto* b=static_cast<const unsigned char*>(p);for(size_t i=0;i<n;++i)if(b[i])return false;return true;}
bool inside(const void* p){auto n=reinterpret_cast<uintptr_t>(p);return n>=object_begin&&n<object_end;}
struct Vm final: randomx::InterpretedVmDefault {
    using Base=randomx::InterpretedVmDefault;
    explicit Vm(randomx_flags flags):Base(flags){
        scratchpad=static_cast<uint8_t*>(rx_secure_alloc(randomx::ScratchpadSize));
        require(scratchpad!=nullptr,"fixture scratchpad allocation");
        std::memset(scratchpad,0xa7,randomx::ScratchpadSize);
        std::memset(&reg,0xa2,sizeof(reg));std::memset(&config,0xa3,sizeof(config));
        std::memset(&mem,0,sizeof(mem));std::memset(tempHash,0xa5,sizeof(tempHash));
        datasetOffset=0;cacheKey="interpreter-fixture-public-input";
        object_begin=reinterpret_cast<uintptr_t>(this);object_end=object_begin+sizeof(*this);
    }
    bool metadata_clean()const {return all_zero(static_cast<const randomx::BytecodeMachine*>(this),sizeof(randomx::BytecodeMachine));}
    bool clean()const {
        return metadata_clean()&&bytecode_address&&all_zero(bytecode_address,bytecode_size)
          &&all_zero(scratchpad,randomx::ScratchpadSize)&&all_zero(&reg,sizeof(reg))
          &&all_zero(&program,sizeof(program))&&all_zero(&config,sizeof(config))
          &&all_zero(&mem,sizeof(mem))&&all_zero(tempHash,sizeof(tempHash))
          &&datasetOffset==0&&cachePtr==nullptr&&cacheKey.empty();
    }
    void run(void* seed)override {
        ++runs;execution_active=true;native_address=nullptr;
        unsigned before=native_wipes, before_vectors=vector_wipes;
        try {Base::run(seed);}catch(...){execution_active=false;throw;}
        execution_active=false;
        require(native_wipes==before+1,"native registers wiped before run returns");
        require(vector_wipes==before_vectors+2,"V2 vector storage wiped before run returns");
        require(metadata_clean(),"compilation metadata clear before run returns");
        require(bytecode_address&&all_zero(bytecode_address,bytecode_size),"bytecode clear before run returns");
    }
protected:
    void datasetPrefetch(uint64_t)override {}
    void datasetRead(uint64_t address,randomx::int_reg_t(&r)[randomx::RegistersCount])override {
        native_address=&r;
        require(metadata_clean(),"metadata already clear while real interpreter executes");
        for(unsigned i=0;i<randomx::RegistersCount;++i)r[i]^=address+0x9e3779b97f4a7c15ULL*(i+1);
        ++reads;
        if(fail_read&&reads==fail_read){fail_poll=polls+1;checkDma();}
    }
};
void reset(){polls=runs=reads=hashes=native_wipes=native_exception_wipes=vector_wipes=vector_exception_wipes=bytecode_wipes=bytecode_exception_wipes=0;fail_poll=fail_read=0;native_address=bytecode_address=nullptr;execution_active=tracking=false;}
void scenario(bool v2,unsigned read_fault,unsigned poll_fault,bool pipeline){
    reset();
    const unsigned initial_fp=_mm_getcsr();
    const unsigned desired_fp=(initial_fp&~_MM_ROUND_MASK)|_MM_ROUND_DOWN;
    bool failed=false;
    {
        Vm vm(v2?RANDOMX_FLAG_V2:RANDOMX_FLAG_DEFAULT);
        std::array<uint8_t,RANDOMX_HASH_SIZE+32> output;output.fill(0xd7);
        const uint8_t input[]={0x11,0x22,0x33,0x44};
        if(pipeline)randomx_calculate_hash_first(&vm,input,sizeof(input));
        fail_read=read_fault;fail_poll=poll_fault?polls+poll_fault:0;
        _mm_setcsr(desired_fp);tracking=true;
        try{
            if(pipeline)randomx_calculate_hash_last(&vm,output.data()+16);
            else randomx_calculate_hash(&vm,input,sizeof(input),output.data()+16);
        }catch(const std::exception&){failed=true;}
        require(_mm_getcsr()==desired_fp,"floating-point state restored");
        require(failed==bool(read_fault||poll_fault),"expected public API result");
        require(output.front()==0xd7&&output.back()==0xd7,"output sentinels unchanged");
        if(failed){
            require(vm.isInvalidated()&&vm.clean(),"all interpreted and base VM state clear before VM destruction");
            require(all_zero(output.data()+16,RANDOMX_HASH_SIZE),"API failure clears output");
            if(read_fault){
                require(native_exception_wipes==1,"live native register storage cleared while exception unwinds");
                require(bytecode_exception_wipes==1,"bytecode cleared while exception unwinds");
                if(v2&&read_fault>1)require(vector_exception_wipes==2,"populated V2 ekey and freg clear while exception unwinds");
            }
            auto previous_runs=runs,previous_hashes=hashes;
            bool rejected=false;
            try{randomx_calculate_hash(&vm,input,sizeof(input),output.data()+16);}catch(const std::exception&){rejected=true;}
            require(rejected&&runs==previous_runs&&hashes==previous_hashes,"invalidated interpreter rejects reuse before KDF or execution");
        }else{
            require(runs==RANDOMX_PROGRAM_COUNT,"production program count unchanged");
            require(reads==RANDOMX_PROGRAM_COUNT*RANDOMX_PROGRAM_ITERATIONS,"production iteration count unchanged");
            require(hashes==RANDOMX_PROGRAM_COUNT+1,"production KDF stage count unchanged");
            require(!all_zero(output.data()+16,RANDOMX_HASH_SIZE),"actual register-derived result available");
            require(native_wipes==RANDOMX_PROGRAM_COUNT,"each actual execution clears native register storage");
            // Refill the observed private bytecode region and public metadata
            // to prove virtual invalidate dispatch clears retained state too.
            std::memset(bytecode_address,0xa8,bytecode_size);
            randomx::NativeRegisterFile temporary{};
            vm.beginCompilation(temporary);
            require(!vm.metadata_clean(),"explicit metadata poison present");
            randomx_vm* public_vm=&vm;public_vm->invalidate();
            require(vm.clean(),"virtual invalidate clears poisoned derived state before destruction");
        }
        tracking=false;
    }
    require(live_watches==0,"monitor released with VM");
    _mm_setcsr(initial_fp);++scenarios;
    std::printf("PASS interpreter v2=%u pipeline=%u fail_read=%u fail_poll=%u runs=%u reads=%u native_unwind=%u vector_unwind=%u\n",v2,pipeline,read_fault,poll_fault,runs,reads,native_exception_wipes,vector_exception_wipes);
}
}
namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){++live_watches;}
DmaWatch::~DmaWatch()noexcept{--live_watches;}
void DmaWatch::check(){++polls;if(fail_poll&&polls==fail_poll)throw std::runtime_error("injected DMA fixture event");}
}
namespace rxargon {
void hash(const char*,const void* in,size_t bytes,void* out,size_t n){
    ++hashes;uint64_t state=0x6a09e667f3bcc909ULL;
    const auto* p=static_cast<const uint8_t*>(in);
    for(size_t i=0;i<bytes;++i)state=(state^p[i])*0x100000001b3ULL;
    auto* q=static_cast<uint8_t*>(out);
    for(size_t i=0;i<n;++i){state^=state<<13;state^=state>>7;state^=state<<17;q[i]=uint8_t(state);}
}
Operation* Operation::current(){return nullptr;}
void Operation::check_current_dma(){throw std::runtime_error("unexpected operation monitor in fixture");}
}
extern "C" {
int rx_dma_preflight(){return 0;}
const char* rx_dma_error_message(int){return "fixture preflight failure";}
int rx_security_init(){return 0;}
const char* rx_security_error(){return "fixture security failure";}
void* rx_secure_alloc(size_t n){void* p=nullptr;return posix_memalign(&p,64,n)?nullptr:p;}
void rx_secure_free(void* p){std::free(p);}
int rx_secure_protect(void*,size_t){return 0;}
void rx_secure_wipe(void* p,size_t n){
    const bool nonzero=tracking&&!all_zero(p,n);
    const bool unwinding=std::uncaught_exception();
    volatile uint8_t* b=static_cast<volatile uint8_t*>(p);for(size_t i=0;i<n;++i)b[i]=0;
    if(!tracking)return;
    require(all_zero(p,n),"observed wipe leaves bytes zero before storage lifetime ends");
    if(n==bytecode_size&&inside(p)){bytecode_address=p;++bytecode_wipes;if(unwinding&&nonzero)++bytecode_exception_wipes;}
    if(execution_active&&p==native_address&&n==sizeof(randomx::NativeRegisterFile)){
        ++native_wipes;if(unwinding&&nonzero)++native_exception_wipes;
    }
    if(execution_active&&!inside(p)&&n==sizeof(rx_vec_i128)*randomx::RegisterCountFlt){
        ++vector_wipes;if(unwinding&&nonzero)++vector_exception_wipes;
    }
}
}
int main(){
    try{
        for(bool v2:{false,true})for(bool pipeline:{false,true}){
            scenario(v2,0,0,pipeline);
            scenario(v2,1,0,pipeline);
            scenario(v2,2,0,pipeline);
            // Checkpoint immediately after the first completed interpreter run.
            scenario(v2,0,pipeline?2:4,pipeline);
        }
        std::printf("INTERPRETER_RESULT checks=%u scenarios=%u passed=true\n",checks,scenarios);return 0;
    }catch(const std::exception& e){std::fprintf(stderr,"FAIL interpreter checks=%u scenarios=%u: %s\n",checks,scenarios,e.what());return 1;}
}
