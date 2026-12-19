// Real protected-thread lifecycle, synthetic public block work, test-only
// observer/affinity/page-lock substitution. No production bypass.
#include "argon2id_hash.hpp"
#include "memory_pool.hpp"
#include "dma_watch.hpp"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <thread>
#include <vector>
#include <pthread.h>
#include <linux/seccomp.h>
#include <sys/syscall.h>
#include <cerrno>
#include <signal.h>
namespace {
unsigned checks=0,scenarios=0,polls=0,worker_polls=0,fail_worker=0,after_slices=0,failure_slice_count=0,topology_calls=0;
bool with_operation=false,entry_failure=false,topology_failure=false,topology_changed=false;
std::atomic<bool> deny_filter{false};
bool fail_creation=false;
int interrupt_signal=0;
std::atomic<bool> interrupted{false};
static_assert(ATOMIC_BOOL_LOCK_FREE==2,"signal-safe fixture flag");
void note_interruption(int) noexcept {interrupted.store(true,std::memory_order_relaxed);}
pthread_t coordinator;
std::atomic<unsigned> active{0},created{0},joined{0},begun{0};
std::atomic<bool> polling{false},concurrent_poll{false};
bool bad_wipe=false;unsigned matrix_wipes=0;void* matrix=nullptr;size_t matrix_size=0;
void check(bool yes,const char* label){++checks;if(!yes)throw std::runtime_error(label);}
bool coordinator_thread(){return pthread_equal(coordinator,pthread_self());}
void observe(){
    if(polling.exchange(true))concurrent_poll=true;
    struct Leave{~Leave(){polling=false;}} leave;
    ++polls;
    if(entry_failure)throw std::runtime_error("entry event");
    check(coordinator_thread(),"observer never runs in filtered workers");
    if(active.load()&&++worker_polls==fail_worker){failure_slice_count=after_slices;
        if(!interrupt_signal)throw std::runtime_error("worker DMA event");
        if(raise(interrupt_signal))throw std::runtime_error("fixture signal delivery failed");}
    std::this_thread::yield();
}
int previous_callback(void*){throw std::runtime_error("unexpected previous callback");}
void scenario(bool operation,unsigned fail,bool entry,bool topology,bool deny=false,bool create=false,int sig=0,bool changed=false){
    interrupt_signal=sig;interrupted=false;
    rxargon::InterruptionScope interrupt_scope(interrupted);
    deny_filter=deny;fail_creation=create;
    with_operation=operation;fail_worker=fail;entry_failure=entry;topology_failure=topology;topology_changed=changed;
    polls=worker_polls=after_slices=topology_calls=matrix_wipes=0;bad_wipe=false;
    created=joined=active=begun=0;polling=concurrent_poll=false;coordinator=pthread_self();
    std::vector<block> memory(2*4*8);for(auto& b:memory)for(auto& word:b.v)word=41;
    matrix=memory.data();matrix_size=memory.size()*sizeof(block);
    argon2_instance_t inst{};inst.memory=memory.data();inst.memory_blocks=memory.size();inst.lanes=inst.threads=2;
    inst.passes=2;inst.lane_length=32;inst.segment_length=8;inst.type=Argon2_id;inst.version=ARGON2_VERSION_13;
    int context=42;inst.cancel_check=previous_callback;inst.cancel_context=&context;
    bool rejected=false;std::string error;
    try{rxargon::fill_parallel(inst);}catch(const std::exception& e){rejected=true;error=e.what();}
    check(rejected==(fail||entry||topology||deny||create||changed),"success/rejection matches injected event");
    check(created==joined&&active==0,"all started workers joined before returning");
    check(!bad_wipe,"matrix erasure follows every worker join");
    check(!concurrent_poll,"worker and owner observer calls serialized");
    check(inst.cancel_check==previous_callback&&inst.cancel_context==&context,"prior callback/context restored on every exit");
    if(rejected){
        check(matrix_wipes==1,"failed matrix erased exactly once");
        bool zero=true;for(auto& b:memory)for(auto word:b.v)zero&=word==0;
        check(zero,"entire failed matrix erased");
        if(entry){check(topology_calls==0&&created==0,"entry event precedes topology and worker creation");check(error=="entry event","entry error retained");}
        else if(topology){check(topology_calls==1&&created==0,"topology failure creates no workers");check(error=="topology failure","topology error retained");}
        else if(deny){check(error.find("Filtro seccomp")!=std::string::npos,"installation failure propagated");check(begun==0,"no segment begins without its filter");}
        else if(changed){check(topology_calls==2&&error.find("Topologia SMT mudou")!=std::string::npos,"late topology change returned no result");}
        else if(create){check(created==1&&after_slices==0,"creation failure releases pending worker without publication");}
        else{check(error==(sig?"Argon2id interrompido":"worker DMA event"),"C-safe callback preserves original exception");check(worker_polls==fail,"sticky cancellation stops observer after first failure");check(after_slices==failure_slice_count,"cancelled segment is not published at slice barrier");}
    }else{
        check(created==16&&after_slices==8,"all lanes/slices/passes executed");
        check(worker_polls>=64&&worker_polls<=128,"worker callbacks invoked throughout synthetic segments");
        check(matrix_wipes==0,"successful matrix retained");
        bool expected=true;for(auto& b:memory)for(auto word:b.v)expected&=word==43;
        check(expected,"successful matrix equals independent expected two-pass work");
    }
    matrix=nullptr;++scenarios;
}
}
namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){}
DmaWatch::~DmaWatch()noexcept{}
void DmaWatch::check(){observe();}
}
extern "C" rxargon::Operation* __wrap__ZN7rxargon9Operation7currentEv(){return with_operation?reinterpret_cast<rxargon::Operation*>(uintptr_t(1)):nullptr;}
extern "C" void __wrap__ZN7rxargon9Operation9check_dmaEv(rxargon::Operation*){observe();}
extern "C" std::vector<int> __wrap__ZN7rxargon13physical_cpusEj(unsigned n){++topology_calls;if(topology_failure)throw std::runtime_error("topology failure");return std::vector<int>(n,(topology_changed&&topology_calls==2)?1:0);}
extern "C" void __wrap__ZN7rxargon18pin_current_threadEi(int){}
extern "C" void __wrap_rx_argon2id_fill_segment(const argon2_instance_t* i,argon2_position_t p){
    struct Active{Active(){++active;}~Active(){--active;}} scope;
    ++begun;
    for(unsigned block_index=0;block_index<i->segment_length;++block_index){
        if(!i->cancel_check||!i->cancel_context)throw std::runtime_error("worker callback absent");
        if(i->cancel_check(i->cancel_context))return;
        for(auto& word:i->memory[p.lane*i->lane_length+p.slice*i->segment_length+block_index].v)++word;
    }
}
extern "C" void __wrap_rx_argon2id_after_slice(const argon2_instance_t*,unsigned,unsigned){++after_slices;}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
extern "C" int __real_pthread_create(pthread_t*,const pthread_attr_t*,void*(*)(void*),void*);
extern "C" int __real_pthread_join(pthread_t,void**);
extern "C" int __wrap_pthread_create(pthread_t* t,const pthread_attr_t* a,void*(*e)(void*),void* c){if(fail_creation&&created==1)return EAGAIN;int r=__real_pthread_create(t,a,e,c);if(!r)++created;return r;}
extern "C" int __wrap_pthread_join(pthread_t t,void** v){int r=__real_pthread_join(t,v);if(!r)++joined;return r;}
extern "C" void __real_rx_secure_wipe(void*,size_t);
extern "C" void __wrap_rx_secure_wipe(void* p,size_t n){if(p==matrix&&matrix){++matrix_wipes;if(active!=0||joined!=created||n!=matrix_size)bad_wipe=true;}__real_rx_secure_wipe(p,n);}
extern "C" long __real_rx_direct_syscall6(long,long,long,long,long,long,long);
extern "C" long __wrap_rx_direct_syscall6(long n,long a,long b,long c,long d,long e,long f){
    if(n==SYS_seccomp&&a==SECCOMP_SET_MODE_FILTER&&deny_filter.load())return -EACCES;
    return __real_rx_direct_syscall6(n,a,b,c,d,e,f);
}
int main(){try{
    alarm(30);
    if(signal(SIGTERM,note_interruption)==SIG_ERR||signal(SIGINT,note_interruption)==SIG_ERR)
        throw std::runtime_error("cannot install fixture signal handlers");
    for(bool operation:{false,true}){
        scenario(operation,0,false,false);scenario(operation,0,true,false);scenario(operation,0,false,true);
        scenario(operation,0,false,false,false,false,0,true);
        scenario(operation,0,false,false,true,false);scenario(operation,0,false,false,false,true);
        scenario(operation,2,false,false,false,false,SIGTERM);
        scenario(operation,2,false,false,false,false,SIGINT);
        for(unsigned fail:{1u,2u,7u,16u})scenario(operation,fail,false,false);
    }
    std::printf("PASS %u checks across %u threaded cancellation scenarios; synthetic work/monitor and test-only MEMLOCK wrappers\n",checks,scenarios);return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL after %u checks: %s\n",checks,e.what());return 1;}}

// Test-only host-policy substitution; no mask or seccomp bypass.
extern "C" void __wrap__ZN7rxargon34require_indirect_branch_mitigationEv(){}

// This fixture substitutes a synthetic Operation pointer by construction.
extern "C" void __wrap__ZNK7rxargon9Operation17check_dram_guardsEv(const rxargon::Operation*){}
