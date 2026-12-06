// Boundary fixture: no production KDF, executable allocation, or generated JIT runs.
#include "dataset.hpp"
#include "jit_compiler.hpp"
#include "dma_watch.hpp"
#include "memory_pool.hpp"
#include "secure_memory.h"
#include <sys/mman.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <unistd.h>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
unsigned jit_constructions = 0, jit_destructions = 0, jit_invalidations = 0;
randomx::JitCompiler* live_jit = nullptr;
}

// These are actual member definitions linked only into this fixture. A real
// C++ object is constructed, but no executable storage is allocated or used.
namespace randomx {
JitCompilerX86::JitCompilerX86()
    : instructionOffsets(), registerUsage{}, code(nullptr), codePos(0),
      vmFlags(RANDOMX_FLAG_DEFAULT) {
    if (live_jit) throw std::logic_error("overlapping fixture JIT lifetime");
    live_jit = this;
    ++jit_constructions;
}
void JitCompilerX86::invalidate() noexcept {
    if (live_jit != this || code != nullptr) std::abort();
    ++jit_invalidations;
}
JitCompilerX86::~JitCompilerX86() {
    if (live_jit != this || code != nullptr || !instructionOffsets.empty())
        std::abort();
    live_jit = nullptr;
    ++jit_destructions;
}
}

namespace {
unsigned checks = 0, scenarios = 0;
void require(bool ok, const char* message) {
    ++checks;
    if (!ok) throw std::logic_error(message);
}
bool pattern(const void* pointer, size_t size, unsigned char expected) {
    const auto* data = static_cast<const unsigned char*>(pointer);
    for (size_t i = 0; i < size; ++i) if (data[i] != expected) return false;
    return true;
}
constexpr int fake_fd = 481;
struct State {
    bool tracking = false, active = false, setup_fail = false, preflight_fail = false;
    unsigned fail_poll = 0, fail_stage = 0, polls = 0, attempted = 0, completed = 0;
    unsigned sockets = 0, binds = 0, closes = 0, preflights = 0, wipes = 0, matrix_wipes = 0;
    randomx_cache* cache = nullptr;
    const void* key = nullptr;
    size_t key_size = 0;
    std::vector<unsigned> events;
} state;

struct Mapping {
    void* base;
    unsigned char* memory;
    size_t page, total;
    Mapping() {
        page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
        total = randomx::CacheSize + 4 * page;
        base = mmap(nullptr, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        require(base != MAP_FAILED, "mapping allocation");
        auto* writable = static_cast<unsigned char*>(base) + page;
        if (mprotect(writable, randomx::CacheSize + 2 * page, PROT_READ | PROT_WRITE)) {
            munmap(base, total);
            throw std::runtime_error("mapping protection");
        }
        memory = writable + page;
    }
    ~Mapping() { munmap(base, total); }
    void reset() {
        std::memset(memory - page, 0x6d, page);
        std::memset(memory, 0xa5, randomx::CacheSize);
        std::memset(memory + randomx::CacheSize, 0xd6, page);
    }
    void sentinels() {
        require(pattern(memory - page, page, 0x6d), "prefix sentinel");
        require(pattern(memory + randomx::CacheSize, page, 0xd6), "suffix sentinel");
    }
};

void poll(bool operation) {
    require(state.tracking && operation == state.active, "monitor route");
    ++state.polls;
    state.events.push_back(state.polls * 2 - 1);
    require(state.completed + 1 == state.polls, "poll follows completed compiler stage");
    require(state.attempted == state.completed, "no failed stage reaches next poll");
    if (state.fail_poll == state.polls) throw std::runtime_error("fixture poll failure");
}
void begin_stage(unsigned stage, const void* jit = nullptr) {
    require(state.tracking && state.polls == stage, "compiler stage follows its poll");
    require(state.completed + 1 == stage && state.attempted + 1 == stage, "compiler stage order");
    if (stage > 1) {
        require(jit == state.cache->jit, "compiler object identity");
        require(jit == live_jit && live_jit->getCode() == nullptr,
                "compiler method receives a live object without executable storage");
    }
    state.attempted = stage;
    state.events.push_back(stage * 2);
}
void finish_stage(unsigned stage) {
    if (state.fail_stage == stage) throw std::runtime_error("fixture compiler stage failure");
    state.completed = stage;
}

struct Case {
    bool active, setup, preflight;
    unsigned fail_poll, fail_stage;
    bool null_empty;
};

void run_case(Mapping& mapping, const Case& test) {
    ++scenarios;
    const unsigned previous_invalidations = jit_invalidations;
    mapping.reset();
    randomx_cache cache{};
    randomx::JitCompiler jit;
    cache.memory = mapping.memory;
    cache.jit = &jit;
    std::memset(&cache.programs, 0x31, sizeof(cache.programs));
    for (auto& program : cache.programs) program.setSize(1);
    cache.reciprocalCache.assign(12, UINT64_C(0x7171717171717171));
    cache.cacheKey.assign(80, 'L');
    uint64_t* old_reciprocals = cache.reciprocalCache.data();
    char* old_key = &cache.cacheKey[0];
    state = State();
    state.active = test.active;
    state.setup_fail = test.setup;
    state.preflight_fail = test.preflight;
    state.fail_poll = test.fail_poll;
    state.fail_stage = test.fail_stage;
    state.cache = &cache;
    state.key = test.null_empty ? nullptr : "public-jit-fixture";
    state.key_size = test.null_empty ? 0 : std::strlen(static_cast<const char*>(state.key));
    state.tracking = true;
    bool threw = false;
    try { randomx::initCacheCompile(&cache, state.key, state.key_size); }
    catch (const std::runtime_error&) { threw = true; }
    state.tracking = false;
    const bool expected_failure = test.setup || test.preflight || test.fail_poll || test.fail_stage;
    require(threw == expected_failure, "expected outcome");
    const unsigned expected_polls = test.setup ? 0 : test.preflight ? 1 :
        test.fail_poll ? test.fail_poll : test.fail_stage ? test.fail_stage : 6;
    const unsigned expected_attempts = test.setup ? 0 : test.preflight ? 1 :
        test.fail_poll ? test.fail_poll - 1 : test.fail_stage ? test.fail_stage : 5;
    require(state.polls == expected_polls, "poll count");
    require(state.attempted == expected_attempts, "stage count and stop after failure");
    require(state.events.size() == state.polls + state.attempted, "event count");
    for (size_t i = 0; i < state.events.size(); ++i)
        require(state.events[i] == i + 1, "exact alternating poll and compiler order");
    require(state.sockets == (test.active ? 0u : 1u), "monitor setup count");
    require(state.binds == (!test.active && !test.setup ? 1u : 0u), "monitor subscription count");
    require(state.closes == (!test.active && !test.setup ? 1u : 0u), "monitor cleanup count");
    require(state.preflights == (expected_attempts ? 1u : 0u), "stub admission count");
    if (threw) {
        require(state.matrix_wipes == 1, "one complete cache wipe");
        require(pattern(cache.memory, randomx::CacheSize, 0), "entire cache memory erased");
        require(pattern(&cache.programs, sizeof(cache.programs), 0), "programs erased");
        require(cache.reciprocalCache.empty() && pattern(old_reciprocals, 12 * sizeof(uint64_t), 0), "live reciprocal bytes erased and invalidated");
        require(cache.cacheKey.empty() && pattern(old_key, 80, 0), "old key bytes erased and invalidated");
        require(!cache.isInitialized(), "cache invalidated");
        require(cache.jitInvalidated && jit_invalidations == previous_invalidations + 1, "JIT revocation invoked exactly once");
        bool rejected_reuse = false;
        try { randomx::initCacheCompile(&cache, state.key, state.key_size); }
        catch (const std::invalid_argument&) { rejected_reuse = true; }
        require(rejected_reuse && jit_invalidations == previous_invalidations + 1, "revoked JIT cache cannot be reinitialized");
    } else {
        require(!state.matrix_wipes, "successful matrix retained");
        require(!cache.jitInvalidated && jit_invalidations == previous_invalidations, "successful JIT retained");
        require(pattern(cache.memory, randomx::CacheSize, 0x3c), "synthetic initialized matrix retained");
        for (auto& program : cache.programs) require(program.getSize() == 1, "initialized programs retained");
        require(cache.reciprocalCache.size() == 12 && pattern(old_reciprocals, 96, 0x42), "initialized reciprocals retained");
        require(cache.cacheKey.size() == 80 && pattern(cache.cacheKey.data(), 80, 'L'), "internal init does not publish API key");
    }
    require(cache.jit == &jit, "JIT identity retained");
    require(live_jit == &jit && jit.getCode() == nullptr,
            "live JIT object retains no executable allocation");
    mapping.sentinels();
}

void invalid_cases(Mapping& mapping) {
    for (unsigned kind = 0; kind < 6; ++kind) {
        ++scenarios;
        mapping.reset();
        randomx_cache cache{};
        randomx::JitCompiler jit;
        cache.memory = kind == 1 ? nullptr : mapping.memory;
        cache.jit = kind == 2 ? nullptr : &jit;
        cache.jitInvalidated = kind == 5;
        std::memset(&cache.programs, 0x31, sizeof(cache.programs));
        cache.reciprocalCache.assign(12, UINT64_C(0x7171717171717171));
        cache.cacheKey.assign(80, 'L');
        const void* key = kind == 3 ? nullptr : "public-jit-fixture";
        const size_t size = kind == 4 ? size_t(UINT32_MAX) + 1 : 1;
        state = State();
        state.tracking = true;
        bool rejected = false;
        try { randomx::initCacheCompile(kind == 0 ? nullptr : &cache, key, size); }
        catch (const std::invalid_argument&) { rejected = true; }
        state.tracking = false;
        require(rejected, "invalid arguments rejected");
        require(!state.sockets && !state.polls && !state.attempted && !state.preflights && !state.wipes, "invalid arguments cause no work or writes");
        require(pattern(mapping.memory, randomx::CacheSize, 0xa5), "invalid argument cache untouched");
        require(pattern(&cache.programs, sizeof(cache.programs), 0x31), "invalid argument programs untouched");
        require(cache.reciprocalCache.size() == 12 && pattern(cache.reciprocalCache.data(), 96, 0x71), "invalid argument reciprocals untouched");
        require(cache.cacheKey.size() == 80 && pattern(cache.cacheKey.data(), 80, 'L'), "invalid argument key untouched");
        mapping.sentinels();
    }
}
}

extern "C" {
int __wrap_rx_security_init(void) { return 0; }
const char* __wrap_rx_security_error(void) { return "fixture metadata"; }
void* __wrap_rx_secure_alloc(size_t n) { return std::malloc(n); }
void __wrap_rx_secure_free(void* p) { std::free(p); }
int __wrap_rx_secure_protect(void*, size_t) { return 0; }
void __real_rx_secure_wipe(void*, size_t);
void __wrap_rx_secure_wipe(void* p, size_t n) {
    __real_rx_secure_wipe(p, n);
    if (!state.tracking) return;
    ++state.wipes;
    if (state.cache && p == state.cache->memory && n == randomx::CacheSize) ++state.matrix_wipes;
}
int __wrap_rx_dma_preflight(void) {
    require(state.tracking && state.attempted == 1 && state.polls == 1, "admission belongs to wrapped initCache");
    require(state.active ? state.sockets == 0 : state.binds == 1, "outer subscription precedes admission");
    ++state.preflights;
    return state.preflight_fail ? 1 : 0;
}
const char* __wrap_rx_dma_error_message(int) { return "fixture admission failure"; }
int __wrap_socket(int domain, int type, int protocol) {
    require(state.tracking && domain == AF_NETLINK && protocol == NETLINK_KOBJECT_UEVENT, "monitor socket identity");
    require(type == (SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC), "monitor socket flags");
    ++state.sockets;
    if (state.setup_fail) { errno = EACCES; return -1; }
    return fake_fd;
}
int __wrap_setsockopt(int fd, int level, int option, const void* value, socklen_t size) {
    require(fd == fake_fd && level == SOL_SOCKET && option == SO_PASSCRED && size == sizeof(int) && *static_cast<const int*>(value) == 1, "monitor credentials option");
    return 0;
}
int __wrap_bind(int fd, const struct sockaddr* address, socklen_t size) {
    const auto* nl = reinterpret_cast<const sockaddr_nl*>(address);
    require(fd == fake_fd && size == sizeof(sockaddr_nl) && nl->nl_family == AF_NETLINK && nl->nl_pid == 0 && nl->nl_groups == 1, "monitor subscription");
    ++state.binds;
    return 0;
}
ssize_t __wrap_recvmsg(int, struct msghdr*, int) { throw std::logic_error("unexpected monitor receive"); }
int __real_close(int);
int __wrap_close(int fd) {
    if (fd == fake_fd) { ++state.closes; return 0; }
    return __real_close(fd);
}
void __wrap__ZN10rxplatform8DmaWatch5checkEv(rxplatform::DmaWatch*) { poll(false); }
rxargon::Operation* __wrap__ZN7rxargon9Operation7currentEv() {
    return state.active ? reinterpret_cast<rxargon::Operation*>(uintptr_t(1)) : nullptr;
}
void __wrap__ZN7rxargon9Operation17check_current_dmaEv() { poll(true); }
void __wrap__ZN7randomx9initCacheEP13randomx_cachePKvm(randomx_cache* cache, const void* key, size_t size) {
    require(cache == state.cache && key == state.key && size == state.key_size, "initCache original arguments");
    begin_stage(1);
    // Admission and initialization are synthetic here; existing real initCache
    // coverage remains separate and no extra production preflight is asserted.
    if (__wrap_rx_dma_preflight()) throw std::runtime_error("fixture initCache admission failure");
    std::memset(cache->memory, 0x3c, randomx::CacheSize);
    std::memset(&cache->programs, 0x42, sizeof(cache->programs));
    for (auto& program : cache->programs) program.setSize(1);
    for (auto& reciprocal : cache->reciprocalCache) reciprocal = UINT64_C(0x4242424242424242);
    finish_stage(1);
}
void __wrap__ZN7randomx14JitCompilerX8613enableWritingEv(randomx::JitCompiler* jit) { begin_stage(2, jit); finish_stage(2); }
void __wrap__ZN7randomx14JitCompilerX8623generateSuperscalarHashERSt5arrayINS_18SuperscalarProgramELm8EERSt6vectorImN8rxsecure9AllocatorImEEE(randomx::JitCompiler* jit, randomx::SuperscalarProgramList& programs, rxsecure::Words& reciprocals) {
    require(&programs == &state.cache->programs && &reciprocals == &state.cache->reciprocalCache, "compiler metadata identity");
    begin_stage(3, jit); finish_stage(3);
}
void __wrap__ZN7randomx14JitCompilerX8623generateDatasetInitCodeEv(randomx::JitCompiler* jit) { begin_stage(4, jit); finish_stage(4); }
void __wrap__ZN7randomx14JitCompilerX8615enableExecutionEv(randomx::JitCompiler* jit) { begin_stage(5, jit); finish_stage(5); }
}

int main() {
    try {
        Mapping mapping;
        for (unsigned mode = 0; mode < 2; ++mode) {
            const bool active = mode != 0;
            run_case(mapping, {active, false, false, 0, 0, false});
            run_case(mapping, {active, false, false, 0, 0, true});
            run_case(mapping, {active, false, true, 0, 0, false});
            for (unsigned point = 1; point <= 6; ++point)
                run_case(mapping, {active, false, false, point, 0, false});
            for (unsigned stage = 1; stage <= 5; ++stage)
                run_case(mapping, {active, false, false, 0, stage, false});
        }
        run_case(mapping, {false, true, false, 0, 0, false});
        invalid_cases(mapping);
        require(jit_constructions == scenarios && jit_destructions == scenarios &&
                live_jit == nullptr, "every fixture JIT object was constructed and destroyed");
        std::cout << "LIFETIME constructions=" << jit_constructions
                  << " destructions=" << jit_destructions << '\n';
        std::cout << "RESULT checks=" << checks << " scenarios=" << scenarios << '\n';
        return 0;
    } catch (const std::exception& error) {
        state.tracking = false;
        std::cerr << "FAIL scenario=" << scenarios << " checks=" << checks << " reason=" << error.what() << '\n';
        return 1;
    }
}

// CPU-only pool entry point shares this fixture's synthetic allocator.
extern "C" void* __wrap_rx_secure_alloc_secret(size_t n) { return __wrap_rx_secure_alloc(n); }
