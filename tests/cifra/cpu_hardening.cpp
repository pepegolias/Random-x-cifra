#include "cpu_hardening.hpp"
#include "argon2id_hash.hpp"
#include "argon2.h"
#include "argon2_core.h"
#include <vector>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <sched.h>
#include <exception>
extern "C" void rx_argon2id_fill_segment(const argon2_instance_t*,argon2_position_t);
extern "C" void rx_argon2id_fill_segment_reference(const argon2_instance_t*,argon2_position_t);
extern "C" void rx_argon2id_after_slice(const argon2_instance_t*,unsigned,unsigned);
unsigned checks=0;
void check(bool ok,const char* name){if(!ok)throw std::runtime_error(name);++checks;std::cout<<"PASS "<<name<<'\n';}
template<class F> void rejects(F f,const char* name){bool no=false;try{f();}catch(const std::exception&){no=true;}check(no,name);}
int main(){try{
    rxargon::require_hardened_cpu();check(true,"real CPU/OS supports AVX2 and CLFLUSH");
    auto cpus=rxargon::physical_cpus(1);check(cpus.size()==1,"physical CPU selected within allowed mask");
    auto all=rxargon::available_physical_cpus();
    check(rxargon::topology_lanes()==all.size()-1,"topology holds one physical core for the coordinator");
    cpu_set_t original;CPU_ZERO(&original);
    if(sched_getaffinity(0,sizeof(original),&original))throw std::runtime_error("affinity snapshot");
    rxargon::pin_current_thread(cpus[0]);
    bool single=rxargon::available_physical_cpus().size()==1;
    rejects([](){rxargon::topology_lanes();},"one allowed core is insufficient for coordinator and worker");
    if(sched_setaffinity(0,sizeof(original),&original))throw std::runtime_error("affinity restoration");
    check(single,"restricted affinity selects one physical core, not host CPU count");
    check(rxargon::topology_lanes()==all.size()-1,"topology follows restored allowed mask");
    rejects([](){rxargon::physical_cpus(0);},"zero lanes rejected");
    rejects([](){rxargon::physical_cpus(66);},"excessive lanes rejected");
    rejects([](){rxargon::pin_current_thread(-1);},"invalid affinity rejected");
    std::exception_ptr error;bool pinned=false;
    std::thread worker([&](){try{rxargon::pin_current_thread(cpus[0]);cpu_set_t mask;
        if(sched_getaffinity(0,sizeof(mask),&mask))throw std::runtime_error("affinity read");
        pinned=CPU_COUNT(&mask)==1&&CPU_ISSET(cpus[0],&mask)&&sched_getcpu()==cpus[0];
    }catch(...){error=std::current_exception();}});worker.join();if(error)std::rethrow_exception(error);
    check(pinned,"real worker pinned before work (not exclusive core reservation)");
    std::vector<block> a(32),b(32);
    for(size_t i=0;i<a.size();++i)for(unsigned j=0;j<128;++j)a[i].v[j]=(i*128+j+1)*UINT64_C(0x9e3779b97f4a7c15);
    b=a;argon2_instance_t x{};x.memory=a.data();x.version=ARGON2_VERSION_13;x.passes=3;
    x.memory_blocks=32;x.segment_length=4;x.lane_length=16;x.lanes=2;x.threads=2;x.type=Argon2_id;
    auto y=x;y.memory=b.data();
    // Primitive differential tests, not a low-cost production KDF profile.
    for(unsigned pass=0;pass<3;++pass)for(unsigned slice=0;slice<4;++slice){
        for(unsigned lane=0;lane<2;++lane){argon2_position_t pos{pass,lane,uint8_t(slice),0};
            rx_argon2id_fill_segment(&x,pos);rx_argon2id_fill_segment_reference(&y,pos);
            check(std::memcmp(a.data(),b.data(),a.size()*sizeof(block))==0,"AVX2 equals scalar Argon2id segment including addressing and XOR passes");
        }
        rx_argon2id_after_slice(&x,pass,slice);
        check(std::memcmp(a.data(),b.data(),a.size()*sizeof(block))==0,"phase-boundary cache flush preserves bytes");
    }
    x.type=Argon2_d;rejects([&](){rx_argon2id_fill_segment(&x,{0,0,0,0});},"Argon2d entry refused");
    check(randomx_argon2_fill_memory_blocks(&x)==ARGON2_INCORRECT_TYPE,"generic matrix entry rejects Argon2d");
    x.type=Argon2_i;rejects([&](){rx_argon2id_fill_segment(&x,{0,0,0,0});},"Argon2i entry refused");
    check(randomx_argon2_fill_memory_blocks(&x)==ARGON2_INCORRECT_TYPE,"generic matrix entry rejects Argon2i");
    argon2_context context{};uint8_t digest[64];
    rejects([&](){rxargon::initial_digest(digest,context,Argon2_d);},"H0 entry rejects Argon2d");
    rejects([&](){rxargon::initial_digest(digest,context,Argon2_i);},"H0 entry rejects Argon2i");
    rxargon::flush_cache_range(reinterpret_cast<uint8_t*>(a.data())+1,71);
    check(std::memcmp(a.data(),b.data(),a.size()*sizeof(block))==0,"unaligned cache range preserved");
    rejects([](){rxargon::flush_cache_range(nullptr,1);},"invalid cache range refused");
    // Protected parallel filling runs in parallel-fill-tests, a fresh process.
    // This process may retain the earlier std::thread's default stack mapping.
    std::cout<<"PASS: "<<checks<<" checks; synthetic primitive blocks, real CPU instructions/affinity; no full KDF validation\n";
    return 0;
}catch(const std::exception& e){std::cerr<<"FAIL: "<<e.what()<<'\n';return 1;}}
