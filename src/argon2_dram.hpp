#pragma once
#include <cstddef>
#include <cstdint>

namespace rxargon { namespace dram {
constexpr size_t GuardBytes=4096;
constexpr uint64_t Top=UINT64_C(0x5aa55aa55aa55aa5);
constexpr uint64_t Bottom=~Top;
void seed_guard(void*,uint64_t);
bool guard_intact(const void*,uint64_t);
bool ecc_reported_active();
}}
