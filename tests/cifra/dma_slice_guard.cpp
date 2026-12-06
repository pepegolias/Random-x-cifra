// New #38.R4 integration fixtures: real rxsecure::Thread lifecycle, synthetic
// segment work and monitor decisions. No production KDF or hardware claim.
// Only this test binary replaces affinity, DMA polling and page-lock calls.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "argon2id_hash.hpp"
#include "memory_pool.hpp"
#include "dma_watch.hpp"
#include <atomic>
#include <chrono>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <linux/netlink.h>

extern "C" {
int __real_pthread_create(pthread_t*,const pthread_attr_t*,void*(*)(void*),void*);
int __real_pthread_join(pthread_t,void**);
void __real_rx_secure_wipe(void*,size_t);
}

namespace {
enum class Mode { success, dma_event, worker_error, create_error, create_and_worker_error };
Mode mode=Mode::success;
bool operation_present=false;
pthread_t coordinator;
unsigned checks=0, scenarios=0, polls=0, local_polls=0, operation_polls=0;
unsigned sockets=0, closes=0, create_calls=0, after_slices=0, wipe_calls=0;
unsigned fail_poll=0, launched_at_failure=0, joined_at_failure=0;
std::atomic<unsigned> started{0},joined{0},active{0},segment_calls{0};
std::atomic<unsigned> completed_slices{0};
std::atomic<bool> release_second{false}, bad_cadence{false}, barrier_timeout{false};
std::atomic<bool> bad_poll_thread{false};
bool bad_poll_join_order=false,bad_wipe_order=false;
bool bad_wipe_size=false,bad_socket=false,unexpected_receive=false;
void* matrix=nullptr;
size_t matrix_bytes=0;
const unsigned test_lanes=2,test_passes=2,test_segment=2;
const unsigned total_slices=test_passes*4,total_workers=total_slices*test_lanes;
const int fixture_fd=79;

void check(bool ok,const char* label) {
    ++checks;
    if(!ok)throw std::runtime_error(label);
}
bool on_coordinator(){return pthread_equal(pthread_self(),coordinator)!=0;}
void wait_until(const std::atomic<bool>& flag) {
    auto limit=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    while(!flag.load()) {
        if(std::chrono::steady_clock::now()>=limit){barrier_timeout=true;return;}
        std::this_thread::yield();
    }
}
void wait_for_second_worker() {
    auto limit=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    while(active.load()<2) {
        if(std::chrono::steady_clock::now()>=limit){barrier_timeout=true;return;}
        std::this_thread::yield();
    }
}
uint64_t marker(unsigned pass,unsigned slice,unsigned lane,unsigned offset) {
    return UINT64_C(0x9e3779b97f4a7c15)*uint64_t(1+pass*1000+slice*100+lane*10+offset);
}
void reset(Mode selected,bool with_operation,unsigned event_poll) {
    mode=selected;operation_present=with_operation;fail_poll=event_poll;
    coordinator=pthread_self();polls=local_polls=operation_polls=0;
    sockets=closes=create_calls=after_slices=wipe_calls=0;
    launched_at_failure=joined_at_failure=0;
    started=0;joined=0;active=0;segment_calls=0;completed_slices=0;
    release_second=false;bad_cadence=false;barrier_timeout=false;
    bad_poll_thread=bad_poll_join_order=bad_wipe_order=bad_wipe_size=false;
    bad_socket=unexpected_receive=false;
}
void poll(bool from_operation) {
    // A regressed worker call must fail before touching coordinator-owned
    // counters; the violation flag is shared with the joining coordinator.
    if(!on_coordinator()) {
        bad_poll_thread.store(true);
        throw std::runtime_error("fixture unexpected worker poll");
    }
    ++polls;
    if(from_operation)++operation_polls;else ++local_polls;
    if(active.load()!=0 || joined.load()!=started.load())bad_poll_join_order=true;
    if(mode==Mode::dma_event && polls==fail_poll) {
        launched_at_failure=started.load();joined_at_failure=joined.load();
        throw std::runtime_error("fixture DMA event");
    }
}

void scenario(Mode selected,bool with_operation,unsigned event_poll,const char* label) {
    reset(selected,with_operation,event_poll);
    std::vector<block> storage(test_lanes*4*test_segment);
    for(size_t i=0;i<storage.size();++i)
        for(unsigned j=0;j<128;++j)storage[i].v[j]=uint64_t(1+i*128+j);
    auto expected=storage;
    for(unsigned pass=0;pass<test_passes;++pass)
        for(unsigned slice=0;slice<4;++slice)
            for(unsigned lane=0;lane<test_lanes;++lane)
                for(unsigned offset=0;offset<test_segment;++offset)
                    for(unsigned j=0;j<128;++j)
                        expected[lane*4*test_segment+slice*test_segment+offset].v[j]^=marker(pass,slice,lane,offset);
    matrix=storage.data();matrix_bytes=storage.size()*sizeof(block);
    argon2_instance_t inst{};
    inst.memory=storage.data();inst.version=ARGON2_VERSION_13;inst.passes=test_passes;
    inst.memory_blocks=static_cast<uint32_t>(storage.size());inst.segment_length=test_segment;
    inst.lane_length=4*test_segment;inst.lanes=inst.threads=test_lanes;inst.type=Argon2_id;
    bool threw=false;std::string error;
    try {rxargon::fill_parallel(inst);}catch(const std::exception& ex){threw=true;error=ex.what();}
    check(threw==(selected!=Mode::success),"expected fill success or rejection");
    check(active.load()==0 && started.load()==joined.load(),"all started workers joined before return");
    check(!bad_poll_thread.load() && !bad_poll_join_order,"only coordinator polls after completed joins");
    check(!bad_wipe_order && !bad_wipe_size,"matrix wipe occurs only after all joins and covers exact matrix");
    check(!bad_cadence.load() && !barrier_timeout.load(),"synthetic workers observe valid cadence without barrier timeout");
    check(!bad_socket && !unexpected_receive,"monitor fixture used expected setup and no real receive");
    if(with_operation) {
        check(sockets==0 && closes==0 && local_polls==0,"Operation reuses monitor without creating local observer");
        check(operation_polls==polls,"Operation checkpoint receives every poll");
    } else {
        check(sockets==1 && closes==1 && operation_polls==0,"unowned fill creates and destroys one local observer");
        check(local_polls==polls,"local observer receives every poll");
    }
    if(selected==Mode::success) {
        check(polls==1+2*total_slices && after_slices==total_slices,"entry and two polls per slice preserve cadence");
        check(started.load()==total_workers && segment_calls.load()==total_workers,"one worker per lane and slice");
        check(wipe_calls==0,"successful matrix remains available");
        check(std::memcmp(storage.data(),expected.data(),matrix_bytes)==0,"success preserves independently expected synthetic result");
    } else {
        check(wipe_calls==1,"failed fill wipes matrix exactly once");
        bool zero=true;for(const auto& item:storage)for(uint64_t word:item.v)zero&=word==0;
        check(zero,"failed matrix has no surviving synthetic output");
        if(selected==Mode::dma_event) {
            const unsigned complete=(event_poll-1)/2;
            check(error=="fixture DMA event" && polls==event_poll,"selected DMA checkpoint aborts immediately");
            check(after_slices==complete && started.load()==complete*test_lanes,
                  "DMA event does not start later slices");
            check(launched_at_failure==joined_at_failure,"all workers joined before injected DMA event");
        } else if(selected==Mode::worker_error) {
            check(error=="fixture worker fault","worker exception propagates after joins");
            check(started.load()==2 && joined.load()==2 && after_slices==0,"worker failure still joins the other active worker");
            check(release_second.load(),"first successful pthread_join released the second worker");
        } else {
            check(create_calls==2 && started.load()==1 && joined.load()==1,"partial creation joins the started worker");
            check(error.find("Pilha/thread protegida indisponivel")!=std::string::npos,
                  "creation exception retains priority over later join error");
            check(after_slices==0,"failed creation prevents after-slice publication");
        }
    }
    matrix=nullptr;matrix_bytes=0;++scenarios;
    std::printf("PASS scenario %s\n",label);
}
}

extern "C" void __wrap_rx_argon2id_fill_segment(const argon2_instance_t* inst,argon2_position_t pos) {
    struct Active {Active(){++active;}~Active(){--active;}} active_guard;
    ++segment_calls;
    if(on_coordinator() || completed_slices.load()!=pos.pass*4+pos.slice)bad_cadence=true;
    if(mode==Mode::worker_error && pos.pass==0 && pos.slice==0) {
        if(pos.lane==0){wait_for_second_worker();throw std::runtime_error("fixture worker fault");}
        wait_until(release_second);
    }
    if(mode==Mode::create_and_worker_error && pos.pass==0 && pos.slice==0)
        throw std::runtime_error("fixture secondary worker fault");
    for(unsigned offset=0;offset<inst->segment_length;++offset)
        for(unsigned j=0;j<128;++j)
            inst->memory[pos.lane*inst->lane_length+pos.slice*inst->segment_length+offset].v[j]^=marker(pos.pass,pos.slice,pos.lane,offset);
}
extern "C" void __wrap_rx_argon2id_after_slice(const argon2_instance_t*,unsigned pass,unsigned slice) {
    if(!on_coordinator() || active.load()!=0 || started.load()!=joined.load() ||
       completed_slices.load()!=pass*4+slice)bad_cadence=true;
    ++after_slices;++completed_slices;
}
extern "C" void __wrap_rx_secure_wipe(void* p,size_t n) {
    if(p==matrix && matrix) {
        ++wipe_calls;
        if(!on_coordinator() || active.load()!=0 || started.load()!=joined.load()) {
            bad_wipe_order=true;return; // Do not create a data race even if production regresses.
        }
        if(n!=matrix_bytes)bad_wipe_size=true;
        __real_rx_secure_wipe(p,n>matrix_bytes?matrix_bytes:n);
    } else __real_rx_secure_wipe(p,n);
}
extern "C" int __wrap_pthread_create(pthread_t* thread,const pthread_attr_t* attr,void*(*entry)(void*),void* context) {
    ++create_calls;
    if((mode==Mode::create_error || mode==Mode::create_and_worker_error) && create_calls==2)return EAGAIN;
    int result=__real_pthread_create(thread,attr,entry,context);
    if(result==0)++started;
    return result;
}
extern "C" int __wrap_pthread_join(pthread_t thread,void** result) {
    int status=__real_pthread_join(thread,result);
    if(status==0){++joined;release_second=true;}
    return status;
}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int flags) {
    if(flags!=(MCL_CURRENT|MCL_FUTURE)){errno=EINVAL;return -1;}return 0;
}
extern "C" std::vector<int> __wrap__ZN7rxargon13physical_cpusEj(unsigned count) {
    if(!on_coordinator())bad_cadence=true;
    std::vector<int> result;for(unsigned i=0;i<count;++i)result.push_back(static_cast<int>(i));return result;
}
extern "C" void __wrap__ZN7rxargon18pin_current_threadEi(int) {
    if(on_coordinator())bad_cadence=true;
}
extern "C" rxargon::Operation* __wrap__ZN7rxargon9Operation7currentEv() {
    // Sentinel is never dereferenced: the instance and static checkpoints are separately wrapped.
    return operation_present?reinterpret_cast<rxargon::Operation*>(uintptr_t(1)):nullptr;
}
extern "C" void __wrap__ZN7rxargon9Operation17check_current_dmaEv(){poll(true);}
extern "C" void __wrap__ZN7rxargon9Operation9check_dmaEv(rxargon::Operation*){poll(true);}
extern "C" void __wrap__ZN10rxplatform8DmaWatch5checkEv(rxplatform::DmaWatch*){poll(false);}
extern "C" int __wrap_socket(int domain,int type,int protocol) {
    ++sockets;if(domain!=AF_NETLINK || protocol!=NETLINK_KOBJECT_UEVENT || !(type&SOCK_CLOEXEC))bad_socket=true;
    return fixture_fd;
}
extern "C" int __wrap_setsockopt(int fd,int,int,const void*,socklen_t) {
    if(fd!=fixture_fd)bad_socket=true;return 0;
}
extern "C" int __wrap_bind(int fd,const sockaddr*,socklen_t) {
    if(fd!=fixture_fd)bad_socket=true;return 0;
}
extern "C" ssize_t __wrap_recvmsg(int,msghdr*,int) {
    unexpected_receive=true;errno=EAGAIN;return -1;
}
extern "C" int __wrap_close(int fd) {
    if(fd!=fixture_fd)bad_socket=true;++closes;return 0;
}

int main() {
    try {
        scenario(Mode::success,false,0,"local-success");
        scenario(Mode::success,true,0,"operation-success");
        scenario(Mode::dma_event,false,1,"local-event-before-first-slice");
        scenario(Mode::dma_event,true,1,"operation-event-before-first-slice");
        scenario(Mode::dma_event,true,3,"operation-event-after-first-slice");
        scenario(Mode::dma_event,false,4,"local-event-before-second-slice");
        scenario(Mode::dma_event,false,1+2*total_slices,"local-event-before-return");
        scenario(Mode::dma_event,true,1+2*total_slices,"operation-event-before-return");
        scenario(Mode::worker_error,false,0,"worker-error-joins-other-active-worker");
        scenario(Mode::create_error,false,0,"partial-create-error-joins-worker");
        scenario(Mode::create_and_worker_error,true,0,"creation-error-retains-priority");
        std::printf("PASS %u checks across %u synthetic slice-guard scenarios; no real KDF/DMA/MEMLOCK validation\n",checks,scenarios);
        std::puts("derive pre/post output checks are not executed here; production costs were not reduced");
        return 0;
    } catch(const std::exception& error) {
        std::fprintf(stderr,"FAIL after %u checks: %s\n",checks,error.what());return 1;
    }
}
