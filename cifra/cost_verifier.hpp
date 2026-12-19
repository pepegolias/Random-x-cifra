// Authenticated, bounded password-verifier evolution, not a ciphertext rekey.
#pragma once
#include "cifra.hpp"
#include <functional>
namespace cifra { namespace costs {
constexpr size_t MAX_RECORD=512;
using Observer=std::function<void()>;
Bytes create(const Bytes& secret,uint64_t epoch,uint32_t passes,const rxsecure::Split& pepper,
             const Observer& check={});
Bytes upgrade(const Bytes& old,uint64_t epoch,uint32_t passes,const rxsecure::Split& pepper,
              const Observer& check={});
bool verify(const Bytes& verifier,const Bytes& secret,uint64_t epoch_floor,
            const rxsecure::Split& pepper,const Observer& check={});
struct Profile { uint64_t epoch; uint32_t passes; };
Profile inspect(const Bytes& verifier,const rxsecure::Split& pepper);
uint32_t recommend(uint32_t passes,uint64_t measured_ms,uint64_t budget_ms);
}}
