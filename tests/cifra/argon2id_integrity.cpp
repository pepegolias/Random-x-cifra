// Synthetic local checks for fail-closed publication, never a hardware fault test.
#include "argon2id_integrity.hpp"
#include "argon2_dram.hpp"
#include <array>
#include <cstdio>
#include <cstring>
using namespace rxargon::integrity;

namespace {
unsigned checks=0;
void require(bool ok,const char* why){++checks;if(!ok)throw std::runtime_error(why);}
template<class F> void rejected(F run,const char* why){
    bool caught=false;try{run();}catch(const std::runtime_error&){caught=true;}
    require(caught,why);
}
}

int main(){try{
    using M=std::array<uint8_t,4096>;
    using O=std::array<uint8_t,32>;
    // BLAKE2b-128("RXC/ARGON2ID/MATRIX-CHECK/v1" || 4096 zero bytes).
    const uint8_t expected[]={0x12,0x59,0x1a,0xf4,0x81,0x82,0x5e,0x8f,0x9f,0xb8,0x3d,0xc6,0x5d,0x3a,0xe6,0x4b};
    {
        M zero{};
        std::array<uint8_t,16> digest{};
        matrix_digest(zero.data(),zero.size(),digest.data(),[](){});
        require(std::memcmp(digest.data(),expected,16)==0,"independent digest vector");
    }
    for(uint32_t passes:{1u,4u,7u}){
        Progress ledger(passes);
        for(uint32_t p=0;p<passes;++p){
            require(ledger.more()&&ledger.pass()==p,"correct pass");
            for(uint8_t s=0;s<4;++s){ledger.before_slice(p,s);ledger.after_slice(p,s);}
            ledger.after_pass();
        }
        require(!ledger.more(),"no extra pass");ledger.finish();
    }
    rejected([](){Progress p(4);p.finish();},"premature end accepted");
    rejected([](){Progress p(4);p.after_pass();},"pass with no slices accepted");
    rejected([](){Progress p(4);p.before_slice(0,1);},"skipped slice accepted");
    rejected([](){Progress p(4);p.after_slice(0,0);p.after_slice(0,0);},"duplicate slice accepted");
    for(const char mode:{'n','m','k','c'}){
        M matrix{};O output{};unsigned calls=0;
        auto compute=[&](uint8_t* candidate){
            require(output==O{},"output exposed before validation");
            require(matrix==M{},"matrix not cleared before reexecution");
            ++calls;matrix.fill(0x47);std::fill_n(candidate,output.size(),0xa7);
            if(calls==2&&mode=='m')matrix[13]^=1;
            if(calls==2&&mode=='k')candidate[17]^=1;
        };
        auto run=[&](){
            verify(matrix.data(),matrix.size(),output.data(),output.size(),
                   [&](){if(calls==2&&mode=='c')throw std::runtime_error("synthetic cancellation");},
                   compute);
        };
        if(mode=='n'){
            run(); O expected_out; expected_out.fill(0xa7);
            require(output==expected_out,"valid output changed");
        }else{
            rejected(run,"fault or cancellation accepted");
            require(matrix==M{}&&output==O{},"failed derivation was not wiped");
        }
        require(calls==2,"expected exactly two work executions");
    }
    {
        alignas(64) M sentinel{};
        rxargon::dram::seed_guard(sentinel.data(),rxargon::dram::Top);
        require(rxargon::dram::guard_intact(sentinel.data(),rxargon::dram::Top),"sentinel accepts its complete pattern");
        sentinel.front()^=1;
        require(!rxargon::dram::guard_intact(sentinel.data(),rxargon::dram::Top),"first corrupted byte refused");
        rxargon::dram::seed_guard(sentinel.data(),rxargon::dram::Bottom);
        sentinel.back()^=1;
        require(!rxargon::dram::guard_intact(sentinel.data(),rxargon::dram::Bottom),"last corrupted byte refused");
    }
    for(bool fault:{false,true}){
        M matrix{};O out{};unsigned calls=0;
        auto compute=[&](uint8_t* candidate){
            ++calls;matrix.fill(0x47);std::fill_n(candidate,out.size(),0xa7);
            if(fault&&calls==3)candidate[0]^=1;
        };
        auto run=[&]{verify(matrix.data(),matrix.size(),out.data(),out.size(),[](){},compute,true);};
        if(fault){
            rejected(run,"third computation mismatch rejected");
            require(out==O{}&&matrix==M{},"third-computation failure wipes output and matrix");
        }else{
            run();require(out[0]==0xa7,"restricted profile preserves output");
        }
        require(calls==3,"restricted profile performs three complete computations");
    }
    std::printf("PASS %u integrity checks; synthetic faults, no physical injection\n",checks);
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
