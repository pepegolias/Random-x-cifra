#pragma once
#include "secure_memory.hpp"
#include <csignal>
#include <functional>

namespace cifra {
struct SealNonces;
namespace remote {
// CLI input acquisition only. The library and memory-wipe RNG stay separate.
constexpr size_t MAX_BYTES = 1280, MAX_RESPONSE = 8192;
rxsecure::Bytes decode(const rxsecure::Bytes& json, size_t expected);
rxsecure::Bytes request(size_t count, const volatile std::sig_atomic_t* stopped);
void fill(uint8_t* output, size_t count, const volatile std::sig_atomic_t* stopped);
// The observer runs synchronously and may throw; no exception crosses libcurl C callbacks.
rxsecure::Bytes request(size_t count, const volatile std::sig_atomic_t* stopped,
                        const std::function<void()>& check);
void fill(uint8_t* output, size_t count, const volatile std::sig_atomic_t* stopped,
          const std::function<void()>& check);
// One request for the two public nonces, without a local fallback.
SealNonces wide_nonces(const volatile std::sig_atomic_t* stopped,
                       const std::function<void()>& check = {});
} }
