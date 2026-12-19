// Synthetic API-boundary tests: public fixture keys, no KDF or JIT execution.
#include "randomx.h"
#include "dataset.hpp"
#include "memory_pool.hpp"
#include "dma_watch.hpp"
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
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
unsigned checks = 0, scenarios = 0;
void require(bool ok, const char* message) {
    ++checks;
    if (!ok) throw std::logic_error(message);
}
bool bytes_equal(const void* p, size_t n, unsigned char v) {
    const unsigned char* b = static_cast<const unsigned char*>(p);
    for (size_t i = 0; i < n; ++i) if (b[i] != v) return false;
    return true;
}
const int fixture_fd = 479;
struct State {
    bool tracking = false, active = false, setup_fail = false;
    bool callback_fail = false, refresh = true;
    int preflight_fail = 0, fail_poll = 0;
    unsigned sockets = 0, sockopts = 0, binds = 0, closes = 0;
    unsigned preflights = 0, polls = 0, callbacks = 0;
    unsigned wipes = 0, matrix_wipes = 0, old_key_wipes = 0;
    randomx_cache* cache = nullptr;
    const void* input = nullptr;
    size_t input_size = 0;
    char* old_key = nullptr;
    size_t old_key_size = 0;
    std::string new_key;
} state;

struct Mapping {
    void* base;
    size_t page, total;
    unsigned char* memory;
    Mapping() {
        page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
        total = randomx::CacheSize + 4 * page;
        base = mmap(nullptr, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        require(base != MAP_FAILED, "fixture mapping");
        unsigned char* writable = static_cast<unsigned char*>(base) + page;
        if (mprotect(writable, randomx::CacheSize + 2 * page, PROT_READ | PROT_WRITE)) {
            munmap(base, total);
            throw std::runtime_error("fixture mprotect");
        }
        memory = writable + page;
    }
    ~Mapping() { munmap(base, total); }
    void reset() {
        std::memset(memory - page, 0x6d, page);
        std::memset(memory, 0xa5, randomx::CacheSize);
        std::memset(memory + randomx::CacheSize, 0xd6, page);
    }
    void check_sentinels() {
        require(bytes_equal(memory - page, page, 0x6d), "prefix sentinel");
        require(bytes_equal(memory + randomx::CacheSize, page, 0xd6), "suffix sentinel");
    }
};

void initialize_fixture(randomx_cache* cache, const void* key, size_t size) {
    require(state.tracking && cache == state.cache, "callback cache identity");
    require(state.polls == 1 && state.preflights == 1, "callback after entry checks");
    require(key == state.input && size == state.input_size, "callback original key arguments");
    if (size) require(std::memcmp(key, state.new_key.data(), size) == 0, "callback key bytes");
    ++state.callbacks;
    std::memset(cache->memory, 0x3c, randomx::CacheSize);
    std::memset(&cache->programs, 0x42, sizeof(cache->programs));
    for (auto& program : cache->programs) program.setSize(1);
    for (auto& reciprocal : cache->reciprocalCache) reciprocal = UINT64_C(0x4242424242424242);
    if (state.callback_fail) throw std::runtime_error("fixture callback failure");
}

void poll_fixture(bool operation) {
    require(state.tracking && operation == state.active, "monitor route");
    require(state.preflights == 1, "preflight before poll");
    ++state.polls;
    require(state.callbacks == ((state.refresh && state.polls > 1) ? 1u : 0u), "callback cadence");
    if (state.refresh && state.polls == 2)
        require(state.old_key_wipes == 0, "candidate not published before post-callback poll");
    if (state.polls == (state.refresh ? 3u : 2u)) {
        require(state.cache->cacheKey.size() == state.new_key.size(), "final poll sees published key size");
        require(state.new_key.empty() || std::memcmp(state.cache->cacheKey.data(), state.new_key.data(), state.new_key.size()) == 0, "final poll sees published key");
    }
    if (state.fail_poll == static_cast<int>(state.polls))
        throw std::runtime_error("fixture poll failure");
}

enum class Fault { none, setup, preflight, poll1, poll2, poll3, callback };
void scenario(Mapping& mapping, bool active, const std::string& old_key,
              const std::string& new_key, bool initialized, bool null_empty, Fault fault) {
    ++scenarios;
    mapping.reset();
    randomx_cache cache{};
    cache.memory = mapping.memory;
    cache.initialize = initialize_fixture;
    std::memset(&cache.programs, 0x31, sizeof(cache.programs));
    for (auto& program : cache.programs) program.setSize(initialized ? 1 : 0);
    cache.reciprocalCache.reserve(16);
    cache.reciprocalCache.assign(12, UINT64_C(0x7171717171717171));
    cache.cacheKey.assign(old_key.data(), old_key.size());
    const std::vector<unsigned char> original_programs(
        reinterpret_cast<const unsigned char*>(&cache.programs),
        reinterpret_cast<const unsigned char*>(&cache.programs) + sizeof(cache.programs));
    uint64_t* old_reciprocals = cache.reciprocalCache.data();
    const size_t old_reciprocal_bytes = cache.reciprocalCache.size() * sizeof(uint64_t);
    state = State();
    state.active = active;
    state.cache = &cache;
    state.refresh = !initialized || old_key != new_key;
    state.new_key = new_key;
    state.input = null_empty ? nullptr : static_cast<const void*>(new_key.data());
    state.input_size = new_key.size();
    state.old_key = old_key.empty() ? nullptr : &cache.cacheKey[0];
    state.old_key_size = old_key.size();
    state.setup_fail = fault == Fault::setup;
    state.preflight_fail = fault == Fault::preflight ? 1 : 0;
    state.callback_fail = fault == Fault::callback;
    state.fail_poll = fault == Fault::poll1 ? 1 : fault == Fault::poll2 ? 2 : fault == Fault::poll3 ? 3 : 0;
    state.tracking = true;
    bool threw = false;
    try { randomx_init_cache(&cache, state.input, state.input_size); }
    catch (const std::runtime_error&) { threw = true; }
    state.tracking = false;
    require(threw == (fault != Fault::none), "expected API outcome");
    const unsigned expected_polls = fault == Fault::setup || fault == Fault::preflight ? 0 :
        state.fail_poll ? static_cast<unsigned>(state.fail_poll) :
        fault == Fault::callback ? 1 : state.refresh ? 3 : 2;
    require(state.polls == expected_polls, "poll count");
    const unsigned expected_callbacks = state.refresh && fault != Fault::setup && fault != Fault::preflight && fault != Fault::poll1 ? 1 : 0;
    require(state.callbacks == expected_callbacks, "callback count");
    require(state.sockets == (active ? 0u : 1u), "socket count");
    require(state.binds == (!active && fault != Fault::setup ? 1u : 0u), "subscribe count");
    require(state.closes == (!active && fault != Fault::setup ? 1u : 0u), "socket cleanup");
    require(state.preflights == (fault == Fault::setup ? 0u : 1u), "preflight count");
    if (threw) {
        require(state.matrix_wipes == 1, "one full matrix wipe");
        require(bytes_equal(cache.memory, randomx::CacheSize, 0), "entire cache matrix erased");
        require(bytes_equal(&cache.programs, sizeof(cache.programs), 0), "entire programs erased");
        require(cache.reciprocalCache.empty(), "reciprocals invalidated");
        require(bytes_equal(old_reciprocals, old_reciprocal_bytes, 0), "old reciprocal bytes erased");
        require(cache.cacheKey.empty() && !cache.isInitialized(), "key and initialized state invalidated");
        if (!old_key.empty()) require(state.old_key_wipes >= 1, "old key explicitly erased");
    } else {
        require(state.matrix_wipes == 0, "successful cache retained");
        require(bytes_equal(cache.memory, randomx::CacheSize, state.refresh ? 0x3c : 0xa5), "complete successful matrix");
        require(cache.isInitialized(), "successful initialized state");
        require(cache.cacheKey.size() == new_key.size(), "published key size");
        require(new_key.empty() || std::memcmp(cache.cacheKey.data(), new_key.data(), new_key.size()) == 0, "published key bytes");
        if (state.refresh) {
            require(old_key.empty() || state.old_key_wipes == 1, "old key erased before replacement");
            require(cache.reciprocalCache.size() == 12, "callback metadata retained");
            require(bytes_equal(cache.reciprocalCache.data(), old_reciprocal_bytes, 0x42), "callback reciprocals retained");
            if (old_key.size() > new_key.size() && cache.cacheKey.data() == state.old_key)
                require(bytes_equal(state.old_key + new_key.size(), old_key.size() - new_key.size(), 0), "shorter key leaves erased retained tail");
        } else {
            require(state.old_key_wipes == 0, "reused key retained");
            require(std::memcmp(&cache.programs, original_programs.data(), original_programs.size()) == 0, "reused programs unchanged");
            require(bytes_equal(cache.reciprocalCache.data(), old_reciprocal_bytes, 0x71), "reused reciprocals unchanged");
        }
    }
    mapping.check_sentinels();
}

void invalid_arguments(Mapping& mapping) {
    for (unsigned kind = 0; kind < 5; ++kind) {
        ++scenarios;
        mapping.reset();
        randomx_cache cache{};
        cache.memory = mapping.memory;
        cache.initialize = initialize_fixture;
        std::memset(&cache.programs, 0x31, sizeof(cache.programs));
        for (auto& program : cache.programs) program.setSize(1);
        cache.reciprocalCache.assign(12, UINT64_C(0x7171717171717171));
        cache.cacheKey.assign(80, 'L');
        const std::vector<unsigned char> programs(
            reinterpret_cast<const unsigned char*>(&cache.programs),
            reinterpret_cast<const unsigned char*>(&cache.programs) + sizeof(cache.programs));
        randomx_cache* argument = kind == 0 ? nullptr : &cache;
        if (kind == 1) cache.memory = nullptr;
        if (kind == 2) cache.initialize = nullptr;
        const void* key = kind == 3 ? nullptr : static_cast<const void*>("public-fixture");
        const size_t size = kind == 4 ? size_t(UINT32_MAX) + 1 : 1;
        state = State();
        state.tracking = true;
        bool rejected = false;
        try { randomx_init_cache(argument, key, size); }
        catch (const std::invalid_argument&) { rejected = true; }
        state.tracking = false;
        require(rejected, "invalid arguments rejected");
        require(!state.sockets && !state.preflights && !state.polls && !state.callbacks && !state.wipes, "invalid arguments have no effects");
        require(bytes_equal(mapping.memory, randomx::CacheSize, 0xa5), "invalid argument matrix unchanged");
        require(std::memcmp(&cache.programs, programs.data(), programs.size()) == 0, "invalid argument programs unchanged");
        require(cache.cacheKey.size() == 80 && bytes_equal(cache.cacheKey.data(), 80, 'L'), "invalid argument key unchanged");
        require(cache.reciprocalCache.size() == 12 && bytes_equal(cache.reciprocalCache.data(), 96, 0x71), "invalid argument reciprocals unchanged");
        mapping.check_sentinels();
    }
}
}

extern "C" {
int __wrap_rx_security_init(void) { return 0; }
const char* __wrap_rx_security_error(void) { return "fixture security"; }
void* __wrap_rx_secure_alloc(size_t n) { return std::malloc(n); }
void __wrap_rx_secure_free(void* p) { std::free(p); }
int __wrap_rx_secure_protect(void*, size_t) { return 0; }
void __real_rx_secure_wipe(void*, size_t);
void __wrap_rx_secure_wipe(void* p, size_t n) {
    __real_rx_secure_wipe(p, n);
    if (!state.tracking) return;
    ++state.wipes;
    if (state.cache && p == state.cache->memory && n == randomx::CacheSize) ++state.matrix_wipes;
    if (p == state.old_key && state.old_key_size && n == state.old_key_size) {
        ++state.old_key_wipes;
        require(bytes_equal(p, n, 0), "old key fully zero while alive");
    }
}
int __wrap_rx_dma_preflight(void) {
    require(state.tracking, "unexpected preflight");
    require(state.active ? !state.sockets : state.binds == 1, "subscription precedes preflight");
    ++state.preflights;
    return state.preflight_fail;
}
const char* __wrap_rx_dma_error_message(int) { return "fixture preflight failure"; }
int __wrap_socket(int domain, int type, int protocol) {
    require(state.tracking && domain == AF_NETLINK && protocol == NETLINK_KOBJECT_UEVENT, "fixture netlink socket");
    require(type == (SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC), "fixture socket flags");
    ++state.sockets;
    if (state.setup_fail) { errno = EACCES; return -1; }
    return fixture_fd;
}
int __wrap_setsockopt(int fd, int level, int option, const void* value, socklen_t size) {
    require(fd == fixture_fd && level == SOL_SOCKET && option == SO_PASSCRED && size == sizeof(int) && *static_cast<const int*>(value) == 1, "fixture credentials setup");
    ++state.sockopts;
    return 0;
}
int __wrap_bind(int fd, const struct sockaddr* address, socklen_t size) {
    const auto* nl = reinterpret_cast<const sockaddr_nl*>(address);
    require(fd == fixture_fd && size == sizeof(sockaddr_nl) && nl->nl_family == AF_NETLINK && nl->nl_pid == 0 && nl->nl_groups == 1, "fixture subscription");
    ++state.binds;
    return 0;
}
ssize_t __wrap_recvmsg(int, struct msghdr*, int) {
    throw std::runtime_error("unexpected real monitor receive");
}
int __real_close(int);
int __wrap_close(int fd) {
    if (fd == fixture_fd) { ++state.closes; return 0; }
    return __real_close(fd);
}
void __wrap__ZN10rxplatform8DmaWatch5checkEv(rxplatform::DmaWatch*) { poll_fixture(false); }
rxargon::Operation* __wrap__ZN7rxargon9Operation7currentEv() {
    return state.active ? reinterpret_cast<rxargon::Operation*>(uintptr_t(1)) : nullptr;
}
void __wrap__ZN7rxargon9Operation17check_current_dmaEv() { poll_fixture(true); }
}

int main() {
    try {
        Mapping mapping;
        const std::string long_key(80, 'L');
        for (unsigned mode = 0; mode < 2; ++mode) {
            const bool active = mode != 0;
            scenario(mapping, active, long_key, long_key, true, false, Fault::none);
            scenario(mapping, active, long_key, "public-new", true, false, Fault::none);
            scenario(mapping, active, long_key, long_key, false, false, Fault::none);
            scenario(mapping, active, long_key, "", true, true, Fault::none);
            scenario(mapping, active, "", "", true, true, Fault::none);
            scenario(mapping, active, "", "", false, false, Fault::none);
            scenario(mapping, active, "public-old", std::string(96, 'N'), true, false, Fault::none);
            for (Fault fault : {Fault::preflight, Fault::poll1, Fault::poll2, Fault::poll3, Fault::callback})
                scenario(mapping, active, long_key, "public-new", true, false, fault);
            for (Fault fault : {Fault::preflight, Fault::poll1, Fault::poll2})
                scenario(mapping, active, long_key, long_key, true, false, fault);
        }
        scenario(mapping, false, long_key, "public-new", true, false, Fault::setup);
        invalid_arguments(mapping);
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
