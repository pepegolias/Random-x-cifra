#pragma once
#include "hardware_counter.hpp"
#include <array>
#include <functional>

namespace cifra { namespace timeguard {
using Check=std::function<void()>;
using Nonce=std::array<uint8_t,32>;
using Delay=std::array<uint8_t,256>;
constexpr unsigned Work=1u<<20;
// Internal deterministic seam for tests. Production always uses Work.
Delay evaluate(const Nonce&,unsigned steps,const Check& check={});
struct Epoch {tpm::Counter counter; Delay delay;};
Epoch admit(const char* domain,const Check& check={},const rxsecure::Split* pepper=nullptr);
Nonce fresh_nonce();
}}
