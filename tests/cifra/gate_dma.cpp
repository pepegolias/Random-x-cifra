// Reuse the existing synthetic keyring/page-lock fixtures and real Ed25519/MAC.
// Deterministic PoW substitution exists only in this separate test executable.
#define main legacy_security_main
#include "security_v11.cpp"
#undef main
#include "dma_watch.hpp"
namespace gate_fixture {
unsigned polls=0,fail_at=0,live=0,poW=0,last_pow_check=0,max_gap=0,scenarios=0;
bool armed=false,setup_failure=false;
struct Event:std::exception{};
void reset(unsigned at=0){polls=poW=last_pow_check=max_gap=0;fail_at=at;armed=true;}
}
namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){if(gate_fixture::setup_failure)throw gate_fixture::Event();++gate_fixture::live;}
DmaWatch::~DmaWatch()noexcept{--gate_fixture::live;}
void DmaWatch::check(){
    using namespace gate_fixture;
    if(!armed)return;
    ++polls;max_gap=std::max(max_gap,poW-last_pow_check);last_pow_check=poW;
    if(polls==fail_at)failure_=DmaWatchFailure::relevant_event;
    if(failure_!=DmaWatchFailure::none)throw Event();
}
}
extern "C" int __real_randomx_blake2b(void*,size_t,const void*,size_t,const void*,size_t);
extern "C" int __wrap_randomx_blake2b(void* out,size_t length,const void* input,size_t size,const void* key,size_t key_size){
    const char domain[]="RXC/POW/v15";
    if(gate_fixture::armed&&length==32&&size==sizeof(domain)-1+64+8&&
       !std::memcmp(input,domain,sizeof(domain)-1)){
        const uint8_t* p=(const uint8_t*)input+size-8;uint64_t nonce=0;
        for(unsigned i=0;i<8;++i)nonce|=uint64_t(p[i])<<(8*i);
        ++gate_fixture::poW;
        // Both words of the actual 16-bit predicate are exercised: the first
        // 512 trials fail; only nonce512 has both bytes zero.
        std::memset(out,0x71,length);auto b=(uint8_t*)out;
        b[0]=uint8_t(nonce==512?0:(nonce&1));b[1]=uint8_t(nonce==512?0:1);
        return 0;
    }
    return __real_randomx_blake2b(out,length,input,size,key,key_size);
}
int main(){try{
    using namespace gate_fixture;
    auto authority=cifra::authority_generate();auto policy=cifra::sign_policy(1,authority.secret,4);
    rxsecure::Array<uint8_t,32> pepper;pepper.fill(0xa5);cifra::provision(authority.pub,policy,pepper);
    cifra::Access access;auto e=envelope();reset();cifra::prepare_gate(e,access);
    unsigned preparation_checks=polls;check(poW==513&&e.pow_nonce==512,"gate traverses unchanged 16-bit predicate");
    check(max_gap<=256,"at most 256 nonce trials between observer checks");check(live==0,"gate observer lifetime ends normally");
    reset();cifra::verify_gate(e,access);unsigned verification_checks=polls;
    check(poW==1&&live==0,"gate verify consumes one PoW check and closes observer");++scenarios;
    for(unsigned at=1;at<=preparation_checks;++at){
        auto trial=envelope();trial.gate.fill(0xa5);reset(at);bool caught=false;
        try{cifra::prepare_gate(trial,access);}catch(const Event&){caught=true;}
        check(caught,"preparation event propagates at every check");
        check(live==0,"preparation failure destroys all nested observers");
        bool cleared=trial.pow_nonce==0;for(auto b:trial.gate)cleared&=b==0;
        check(cleared,"failed preparation clears pending authentication output");
        check(max_gap<=256,"failed preparation retains bounded nonce batch");++scenarios;
    }
    for(unsigned at=1;at<=verification_checks;++at){
        reset(at);bool caught=false;try{cifra::verify_gate(e,access);}catch(const Event&){caught=true;}
        check(caught&&live==0,"verification event propagates and closes observers");++scenarios;
    }
    reset();auto setup=envelope();setup.gate.fill(0xa5);setup_failure=true;bool setup_caught=false;
    try{cifra::prepare_gate(setup,access);}catch(const Event&){setup_caught=true;}setup_failure=false;
    bool setup_cleared=setup.pow_nonce==0;for(auto b:setup.gate)setup_cleared&=b==0;
    check(setup_caught&&setup_cleared&&live==0,"observer setup failure clears pending gate output");++scenarios;
    reset();auto bad=e;bad.gate[31]^=1;rejects([&](){cifra::verify_gate(bad,access);},"invalid MAC remains rejected");
    armed=false;std::cout<<"RESULT scenarios="<<scenarios<<" checks="<<checks<<" real_Ed25519_MAC=true deterministic_PoW_fixture=true production_POW_BITS="<<cifra::POW_BITS<<" physical_DMA=false\n";return 0;
}catch(const std::exception& e){gate_fixture::armed=false;std::cerr<<"FAIL gate fixture: "<<e.what()<<"\n";return 1;}}
