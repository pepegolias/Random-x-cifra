// Proposal 39.R3: synthetic fixtures are linked into this test only.
// Public clock data is supplementary diversification, not claimed entropy.
#include "salt_clock.hpp"
#include "cpu_entropy.hpp"
#include "salt.hpp"
#include "instance_entropy.hpp"
#include "signed_seed.hpp"
#include "hardware_counter.hpp"
#include "blake2/blake2.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>

namespace {
unsigned checks;
bool native_clocks;
std::array<timespec,4> readings;
unsigned clock_calls, salt_rng_calls, tpm_calls, generation_calls;
int generation_mode, generation_fail_at, generation_change_at;
uint8_t generation_byte, signed_seed_byte;
int signed_seed_mode;
int clock_error_at = -1, clock_unexpected_at = -1, rng_mode;
bool tpm_error,cpu_error;
uint8_t cpu_byte;
uint64_t tsc0,tsc1;
cifra::signed_seed::Challenge bound_challenge{};
uint8_t rng_byte = 0x24;
cifra::tpm::Counter hardware;
std::string events;

void check(bool ok, const char* label) {
    if (!ok) throw std::runtime_error(label);
    ++checks;
    std::cout << "PASS " << label << '\n';
}

template<class F> void rejects(F f, const char* label) {
    bool rejected = false;
    try { f(); } catch (const std::exception&) { rejected = true; }
    check(rejected, label);
}

void fixture() {
    native_clocks = false;
    readings[0] = timespec{1700000000,100};
    readings[1] = timespec{123456,200};
    readings[2] = timespec{1700000001,300};
    readings[3] = timespec{123457,400};
    clock_calls = salt_rng_calls = tpm_calls = generation_calls = 0;
    generation_mode = 0; generation_fail_at = generation_change_at = -1;
    generation_byte = 0x31;
    signed_seed_mode = 0; signed_seed_byte = 0x42;
    clock_error_at = clock_unexpected_at = -1;
    rng_mode = 0; rng_byte = 0x24; tpm_error = false;cpu_error=false;cpu_byte=0x62;tsc0=111;tsc1=222;
    hardware.name.fill(0x55); hardware.name[0] = 0; hardware.name[1] = 0x0b;
    hardware.value = 7;
    events.clear();
}

cifra::Salt generate(const cifra::Salt& input, uint32_t day=20261017,
                     uint32_t group=1, uint32_t user=7, uint32_t sequence=9,
                     bool salt_file=false) {
    clock_calls = salt_rng_calls = tpm_calls = generation_calls = 0;
    events.clear();
    return cifra::hybrid_salt(input,day,group,user,sequence,salt_file);
}

bool same(const cifra::Salt& a, const cifra::Salt& b) {
    return std::equal(a.begin(),a.end(),b.begin());
}

std::string hex(const uint8_t* p, size_t n) {
    static const char digits[]="0123456789abcdef";
    std::string result;
    for (size_t i=0;i<n;++i) {
        result.push_back(digits[p[i]>>4]); result.push_back(digits[p[i]&15]);
    }
    return result;
}

uint64_t le(const uint8_t* p, unsigned n) {
    uint64_t value=0;
    for (unsigned i=0;i<n;++i) value |= uint64_t(p[i]) << (8*i);
    return value;
}

void helper_tests() {
    fixture();
    const auto normal = cifra::detail::sample_salt_clocks();
    check(normal.size()==24 && clock_calls==2 && events=="CM", "helper samples COARSE then RAW exactly once");
    check(le(normal.data(),8)==1700000000 && le(normal.data()+8,4)==100 &&
          le(normal.data()+12,8)==123456 && le(normal.data()+20,4)==200,
          "helper uses fixed-width little-endian seconds and nanoseconds");

    fixture();
    readings[0].tv_sec=std::numeric_limits<time_t>::min();
    readings[0].tv_nsec=999999999;
    readings[1].tv_sec=std::numeric_limits<time_t>::max();
    readings[1].tv_nsec=999999999;
    const auto extremes=cifra::detail::sample_salt_clocks();
    check(le(extremes.data(),8)==uint64_t(std::numeric_limits<time_t>::min()) &&
          le(extremes.data()+12,8)==uint64_t(std::numeric_limits<time_t>::max()),
          "signed civil minimum and raw maximum encode without subtraction or overflow");
    check(le(extremes.data()+8,4)==999999999 && le(extremes.data()+20,4)==999999999,
          "maximum valid nanoseconds retain exact value");

    fixture();
    readings[0]=timespec{-1,0}; readings[1]=timespec{0,0};
    const auto negative=cifra::detail::sample_salt_clocks();
    check(le(negative.data(),8)==UINT64_MAX && le(negative.data()+12,8)==0,
          "negative civil seconds use defined modulo encoding; zero raw seconds accepted");

    fixture(); native_clocks=true;
    const auto live=cifra::detail::sample_salt_clocks();
    check(le(live.data()+8,4)<1000000000 && le(live.data()+20,4)<1000000000,
          "real kernel COARSE and RAW clocks sampled successfully");
    check(clock_calls==2, "real clock test performed both required calls");
    native_clocks=false;
}

void integration_tests() {
    cifra::Salt input{}; input.fill(0x42);
    fixture(); const auto reference=generate(input);
    check(clock_calls==4 && salt_rng_calls==1 && tpm_calls==1 &&
          generation_calls==3 && events=="GCMRSGTCMG",
          "kernel generation and clock samples bracket CSPRNG and TPM acquisition");
    // Python hashlib reference, computed independently from the documented
    // byte layout. This validates all 20 blocks and every legacy input field.
    const char expected_first[]="1bcfad009d1cf12fb1e1e9dc66e3c0af3b57f61bcc63472eb1a894a1d9dadd1f03fcc38711dcb2a2fab62d43bbdfb602d858283dce6c2693044a2c436f843c33";
    const char expected_digest[]="a573792cadc089f6d33dce2bcbbdb0ecd495eff3b49a07970a8edbc8461a677da9086349e8674491655db007995bef868728071ee17c1f521e095ac5c72774fd";
    uint8_t digest[64];
    check(hex(reference.data(),64)==expected_first, "salt first block matches independent Python hashlib KAT");
    check(blake2b(digest,64,reference.data(),reference.size(),nullptr,0)==0 &&
          hex(digest,64)==expected_digest, "all 1280 salt bytes match independent Python hashlib digest");
    fixture(); check(same(reference,generate(input)), "identical public clocks and fixed fixture inputs remain deterministic");

    for (unsigned i=0;i<4;++i) {
        fixture(); ++readings[i].tv_sec;
        check(!same(reference,generate(input)), "each clock at each phase affects salt through seconds");
        fixture(); ++readings[i].tv_nsec;
        check(!same(reference,generate(input)), "each clock at each phase affects salt through nanoseconds");
    }
    fixture(); readings[2]=readings[0]; readings[3]=readings[1];
    check(generate(input).size()==1280, "equal coarse/raw samples are accepted without claiming fresh entropy");
    fixture(); readings[2].tv_sec=readings[0].tv_sec-1;
    check(generate(input).size()==1280, "civil clock rollback is accepted without duration arithmetic");
    fixture(); readings[0].tv_sec=std::numeric_limits<time_t>::min();
    readings[2].tv_sec=std::numeric_limits<time_t>::max();
    readings[1].tv_sec=readings[3].tv_sec=std::numeric_limits<time_t>::max();
    check(generate(input).size()==1280, "extreme valid clock pairs enter final salt without overflow");

    fixture(); check(!same(reference,generate(input,20261018)), "legacy day field remains in salt");
    fixture(); check(!same(reference,generate(input,20261017,2)), "legacy group field remains in salt");
    fixture(); check(!same(reference,generate(input,20261017,1,8)), "legacy user field remains in salt");
    fixture(); check(!same(reference,generate(input,20261017,1,7,10)), "legacy sequence field remains in salt");
    fixture(); check(!same(reference,generate(input,20261017,1,7,9,true)), "legacy purpose domain remains distinct");
    fixture(); input[0]^=1; check(!same(reference,generate(input)), "first input salt byte retained"); input[0]^=1;
    fixture(); input[1279]^=1; check(!same(reference,generate(input)), "last input salt byte retained"); input[1279]^=1;
    fixture(); ++rng_byte; check(!same(reference,generate(input)), "original CSPRNG contribution remains in salt");
    fixture(); ++hardware.value; check(!same(reference,generate(input)), "original TPM counter remains in salt");
    fixture(); hardware.name[33]^=1; check(!same(reference,generate(input)), "original pinned TPM name remains in salt");

    for (unsigned i=0;i<4;++i) {
        fixture(); clock_error_at=int(i);
        rejects([&](){generate(input);}, "failure at each clock read prevents salt generation");
        check(clock_calls==i+1 && salt_rng_calls==(i<2?0U:1U) && tpm_calls==(i<2?0U:1U),
              "clock failure stops at its actual stage without replacement inputs");
        fixture(); clock_unexpected_at=int(i);
        rejects([&](){generate(input);}, "unexpected nonzero clock return prevents salt generation");
        for (long invalid : {-1L,1000000000L}) {
            fixture(); readings[i].tv_nsec=invalid;
            rejects([&](){generate(input);}, "invalid nanoseconds at each read prevent salt generation");
        }
    }
    for (unsigned i : {1U,3U}) {
        fixture(); readings[i].tv_sec=-1;
        rejects([&](){generate(input);}, "negative RAW seconds prevent salt generation");
    }
    for (int mode : {1,2,3}) {
        fixture(); rng_mode=mode;
        rejects([&](){generate(input);}, "CSPRNG unavailable, empty or oversized read remains fatal");
        check(clock_calls==2 && tpm_calls==0, "CSPRNG failure cannot be bypassed by clock samples");
    }
    fixture(); rng_mode=4;
    check(same(reference,generate(input)), "EINTR and short CSPRNG reads retain original salt semantics");
    fixture(); generation_mode=1; signed_seed_mode=1;
    const auto vm=generate(input);
    check(!same(reference,vm), "virtual domain and VM identifier affect salt");
    fixture(); generation_mode=1; signed_seed_mode=1; generation_byte^=1;
    check(!same(vm,generate(input)), "equal clocks, CSPRNG and TPM cannot erase VM diversification");
    const auto with_seed=vm;
    fixture(); generation_mode=1; signed_seed_mode=0;
    rejects([&](){generate(input);}, "signed seed mandatory for VM");
    check(tpm_calls==0,"missing VM relay fails before TPM");
    fixture(); generation_mode=1; signed_seed_mode=1;generate(input);
    const auto challenge=bound_challenge;
    fixture(); generation_mode=1; signed_seed_mode=1;++cpu_byte;generate(input);
    check(challenge!=bound_challenge,"CPU randomness changes the authenticated challenge");
    fixture(); generation_mode=1; signed_seed_mode=1; signed_seed_byte^=1;
    check(!same(with_seed,generate(input)), "different authenticated seeds change the salt");
    fixture(); generation_mode=1; signed_seed_mode=1; signed_seed_mode=2;
    rejects([&](){ generate(input); }, "configured seed source failure refuses the salt");
    check(tpm_calls==0, "seed source failure cannot consume TPM counter");
    fixture(); generation_mode=1; signed_seed_mode=1; generation_change_at=2;
    rejects([&](){ generate(input); }, "generation change during signed seed exchange is refused");
    check(tpm_calls==0, "restored seed exchange stops before TPM");
    fixture(); generation_mode=1; signed_seed_mode=1; generation_change_at=1;
    rejects([&](){ generate(input); }, "generation change during the CSPRNG read rejects salt");
    check(tpm_calls==0, "no TPM counter is consumed after failed pre-counter check");
    fixture(); generation_mode=1; signed_seed_mode=1; generation_change_at=3;
    rejects([&](){ generate(input); }, "generation change before return rejects salt");
    fixture(); generation_mode=1; signed_seed_mode=1; generation_fail_at=0;
    rejects([&](){ generate(input); }, "VM without a verified generation is refused");
    check(!salt_rng_calls && !tpm_calls, "unverified generation has no RNG/TPM side effects");
    fixture(); generation_mode=1; signed_seed_mode=1; generation_fail_at=2;
    rejects([&](){ generate(input); }, "generation source disappearance refuses publication");
    fixture();
    const auto child=fork();
    check(child>=0, "fork fixture created");
    if (!child) {
        bool refused=false;
        try { generate(input); } catch (const std::exception&) { refused=true; }
        _exit(refused && !generation_calls && !salt_rng_calls && !tpm_calls ? 0 : 1);
    }
    int status=0;
    check(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0,
          "child without exec refuses before generation, CSPRNG and TPM");
    fixture(); cpu_error=true;
    rejects([&](){generate(input);},"CPU source unavailable is fatal");
    check(tpm_calls==0,"CPU failure happens before TPM");
    fixture(); tsc1=tsc0;
    rejects([&](){generate(input);},"non-advancing TSC rejected");
    fixture(); ++cpu_byte;check(!same(reference,generate(input)),"native CPU randomness contributes");
    fixture(); ++tsc1;check(!same(reference,generate(input)),"ordered TSC samples contribute");
    fixture(); tpm_error=true;
    rejects([&](){generate(input);}, "TPM failure remains fatal with clocks available");
    check(clock_calls==2 && tpm_calls==1, "TPM failure does not proceed to final clock pair or derivation");
}
}

extern "C" int __real_rx_direct_clock_gettime(clockid_t,struct timespec*);
extern "C" int __wrap_rx_direct_clock_gettime(clockid_t clock,struct timespec* result) {
    const unsigned index=clock_calls++;
    if (clock==CLOCK_REALTIME_COARSE) events.push_back('C');
    else if (clock==CLOCK_MONOTONIC_RAW) events.push_back('M');
    else { errno=EINVAL; return -1; }
    if (native_clocks) return __real_rx_direct_clock_gettime(clock,result);
    if (index>=readings.size() || clock!=(index%2?CLOCK_MONOTONIC_RAW:CLOCK_REALTIME_COARSE)) {
        errno=EINVAL; return -1;
    }
    if (int(index)==clock_error_at) { errno=EIO; return -1; }
    if (int(index)==clock_unexpected_at) return 1;
    *result=readings[index]; return 0;
}

extern "C" int __wrap_rx_salt_generation_id(uint8_t* destination) {
    const int index=static_cast<int>(generation_calls++);
    events.push_back('G');
    if (index==generation_fail_at) return -1;
    std::memset(destination, generation_mode ? generation_byte+(index==generation_change_at) : 0,
                RX_SALT_VM_ID_BYTES);
    return generation_mode;
}
extern "C" bool __wrap_rx_salt_cpu_sample(uint8_t* seed,uint64_t* stamp){
    events.push_back('S');
    if(cpu_error)return false;
    std::memset(seed,cpu_byte,32);stamp[0]=tsc0;stamp[1]=tsc1;return true;
}
extern "C" bool __wrap_rx_salt_signed_seed(const cifra::signed_seed::Generation& vm,
                                            const cifra::signed_seed::Challenge& challenge,
                                            cifra::signed_seed::Seed& seed) {
    bound_challenge=challenge;
    if(vm.front()!=generation_byte)throw std::runtime_error("fixture wrong VMGenID");
    if(signed_seed_mode==2)throw std::runtime_error("fixture seed source rejected");
    if(signed_seed_mode==0)return false;
    seed.fill(signed_seed_byte);
    return true;
}

extern "C" ssize_t __wrap_rx_salt_read_entropy(void* destination,size_t length) {
    events.push_back('R'); ++salt_rng_calls;
    if (rng_mode==1) { errno=EAGAIN; return -1; }
    if (rng_mode==2) return 0;
    if (rng_mode==3) return ssize_t(length+1);
    if (rng_mode==4 && salt_rng_calls==1) { errno=EINTR; return -1; }
    const size_t count=rng_mode==4?std::min(length,size_t(7)):length;
    std::memset(destination,rng_byte,count); return ssize_t(count);
}

extern "C" int __wrap_rx_direct_mlock(const void*,size_t) { return 0; }
extern "C" int __wrap_rx_direct_mlockall(int) { return 0; }
extern "C" cifra::tpm::Counter __wrap__ZN5cifra3tpm21next_hardware_counterEv() {
    events.push_back('T'); ++tpm_calls;
    if (tpm_error) throw std::runtime_error("test TPM failure");
    return hardware;
}

int main() {
    try {
        helper_tests(); integration_tests();
        std::cout << "PASS: " << checks << " focused checks; real clock sampling plus synthetic fixtures.\n"
                     "No TPM, MEMLOCK, entropy quantity or snapshot-uniqueness certification.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL after " << checks << " checks: " << e.what() << '\n';
        return 1;
    }
}
