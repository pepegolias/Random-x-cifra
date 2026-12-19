// Experimental 1280-byte state permutations. BSD-3-Clause.
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include "secure_memory.hpp"
#include "argon2id_hash.hpp"

namespace rxwide {
constexpr size_t STATE_BYTES=1280, HALF_BYTES=640;
constexpr unsigned ROUNDS=4;
using State=rxsecure::Array<uint8_t,STATE_BYTES>;

// Each round preserves both halves. Hash outputs are round masks only.
// Reversible for a fixed domain and context, not a one-way password KDF.
State argon(const State& input,const char* domain,const void* context,size_t size,
            bool inverse=false,uint32_t memory=1048576,uint32_t passes=rxargon::PASSES,uint32_t lanes=rxargon::effective_lanes());
// RXCIFR16: each Argon2id call has exactly 64-byte raw output and a
// 64-byte domain-separated salt derived from the complete archive salt.
State argon_v16(const State&,const uint8_t* salt,size_t salt_size,const void* context,size_t size,
                bool inverse=false,uint32_t memory=1048576,uint32_t passes=rxargon::PASSES,uint32_t lanes=rxargon::effective_lanes());
// Complete state enters/leaves this API. Internally invokes four RandomX VMs,
// using the current 640-byte half as each cache key and a 640-byte round mask.
State randomx(const State& input,const void* context,size_t size,
              bool portable=false,bool inverse=false);
}
