#pragma once
#include <array>
#include <cstdint>
namespace cifra { namespace detail {
// Supplementary public timing data, not a replacement for the CSPRNG or TPM.
// COARSE then RAW: signed64 seconds (mod 2^64, LE), uint32 nanoseconds (LE).
using SaltClockSample = std::array<uint8_t,24>;
SaltClockSample sample_salt_clocks();
}}
