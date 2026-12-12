#pragma once
#include "time_guard.hpp"
#include <cstddef>
#include <vector>

namespace cifra { namespace roughtime {
using Wire=std::vector<uint8_t>;
using Key=timeguard::Nonce;
struct Interval {uint64_t lower,upper;};
struct Sample {Interval epoch; uint64_t raw_ns;};
Wire request(const Key& key,const timeguard::Nonce& nonce);
Interval verify(const Key& key,const timeguard::Nonce& nonce,const Wire& sent,const uint8_t* packet,size_t bytes);
Interval intersect(const Interval&,const Interval&);
uint64_t raw_tick();
Interval advance(const Sample&,uint64_t observed);
Sample fetch(const timeguard::Check&);
// Fresh verified UTC interval; no wall-clock fallback.
Interval current(const timeguard::Check& check={});
}}
