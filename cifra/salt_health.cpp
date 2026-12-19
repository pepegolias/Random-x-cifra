#include "salt_health.hpp"
#include "blake2/blake2.h"
#include "direct_syscalls.h"
#include <array>
#include <cstring>
#include <mutex>
#include <sched.h>
#include <stdexcept>
#include <time.h>

namespace cifra { namespace salt_health {
bool distribution(const Salt& s) noexcept {
    unsigned ones=0,runs=0,run=0,prior=2;
    std::array<unsigned,16> poker{};
    for(uint8_t byte:s){
        ++poker[byte&15];++poker[byte>>4];
        for(unsigned j=0;j<8;++j){
            const unsigned bit=(byte>>j)&1;
            ones+=bit;
            if(prior!=bit){++runs;run=1;prior=bit;}else ++run;
            if(run>=40)return false;
        }
    }
    if(ones<4800||ones>5440||runs<4800||runs>5440)return false;
    unsigned chi160=0;
    for(unsigned bin:poker){int delta=int(bin)-160;chi160+=unsigned(delta*delta);}
    return chi160<=67*160;
}
bool correlated(const Salt& a,const Salt& b) noexcept {
    unsigned diff=0;
    for(size_t i=0;i<a.size();++i)diff+=unsigned(__builtin_popcount(unsigned(a[i]^b[i])));
    // First two-sided tail below 0.001 for Binomial(10240, 1/2).
    return diff<=5120-167||diff>=5120+167;
}
void Monitor::ensure_unlocked() const{
    if(locked_)throw std::runtime_error("Salt: gerador bloqueado apos falha de saude");
}
void Monitor::reject(){
    locked_=true;have_=false;wipe(previous_.data(),previous_.size());
    throw std::runtime_error("Salt: falha de saude da entropia; operacao recusada");
}
void Monitor::accept(const Salt& salt){
    ensure_unlocked();
    if(!distribution(salt)||(have_&&correlated(previous_,salt)))reject();
    previous_=salt;have_=true;
}
namespace {
struct State {
    std::mutex mutex;
    Monitor monitor;
    rxsecure::Array<uint8_t,16> os_last{},cpu_last{};
    bool raw_seen=false;
};
State& state(){static State value;return value;}
bool repeats(const uint8_t* p,size_t n,const uint8_t* previous){
    for(size_t i=0;i<n;i+=16){
        const uint8_t* block=p+i;
        if(previous&&equal(previous,block,16))return true;
        for(size_t j=0;j<i;j+=16)if(equal(p+j,block,16))return true;
    }
    return false;
}
uint64_t clock_raw(){
    timespec t{};
    if(rx_direct_clock_gettime(CLOCK_MONOTONIC_RAW,&t)||t.tv_sec<0||t.tv_nsec<0||
       t.tv_nsec>=1000000000||uint64_t(t.tv_sec)>UINT64_MAX/1000000000-1)
        throw std::runtime_error("Salt: amostra de jitter indisponivel");
    return uint64_t(t.tv_sec)*1000000000+uint64_t(t.tv_nsec);
}
}
void validate(const uint8_t* os,const uint8_t* cpu){
    auto& s=state();std::lock_guard<std::mutex> lock(s.mutex);s.monitor.ensure_unlocked();
    if(repeats(os,64,s.raw_seen?s.os_last.data():nullptr)||
       repeats(cpu,32,s.raw_seen?s.cpu_last.data():nullptr))s.monitor.reject();
    std::copy_n(os+48,16,s.os_last.begin());std::copy_n(cpu+16,16,s.cpu_last.begin());
    s.raw_seen=true;
}
void condition(uint8_t* salt){
    auto& s=state();std::lock_guard<std::mutex> lock(s.mutex);s.monitor.ensure_unlocked();
    // Scheduling latency is supplemental: zero deltas are allowed and
    // no entropy estimate or independence assumption is made for this data.
    constexpr uint8_t domain[]="RXC/SALT/CONDITIONER/v20";
    rxsecure::Array<uint8_t,1280+32*8+4> transcript{};
    std::copy_n(salt,1280,transcript.begin());
    uint64_t last=clock_raw();
    for(size_t i=0;i<32;++i){
        if(sched_yield())s.monitor.reject();
        const uint64_t now=clock_raw();
        if(now<last)s.monitor.reject();
        store64(transcript.data()+1280+8*i,now-last);last=now;
    }
    Salt out{};
    for(unsigned i=0;i<20;++i){
        for(unsigned b=0;b<4;++b)transcript[1280+32*8+b]=uint8_t(i>>(8*b));
        if(blake2b(out.data()+64*i,64,transcript.data(),transcript.size(),domain,sizeof(domain)))
            s.monitor.reject();
    }
    s.monitor.accept(out);
    std::copy(out.begin(),out.end(),salt);
}
}}
extern "C" void rx_salt_validate_sources(const uint8_t* os,const uint8_t* cpu){
    cifra::salt_health::validate(os,cpu);
}
extern "C" void rx_salt_condition_and_check(uint8_t* salt){
    cifra::salt_health::condition(salt);
}
