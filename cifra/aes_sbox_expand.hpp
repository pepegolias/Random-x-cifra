#pragma once
#include <cstddef>
#include <cstdint>
#include <immintrin.h>

namespace cifra { namespace round_sbox {
static inline uint8_t xtime(uint8_t x) noexcept {
    return uint8_t((unsigned(x) << 1) ^ (0x1bu & (0u - (unsigned(x) >> 7))));
}
static inline uint8_t multiply(uint8_t a, uint8_t b) noexcept {
    uint8_t result = 0;
    for (unsigned i = 0; i < 8; ++i) {
        result ^= uint8_t(a & (0u - (b & 1u)));
        a = xtime(a); b >>= 1;
    }
    return result;
}
// FIPS 197 SubBytes, with no data-dependent lookup table.
static inline uint8_t subbyte(uint8_t x) noexcept {
    uint8_t a = x, r = 1;
    for (unsigned power = 254; power; power >>= 1) {
        if (power & 1) r = multiply(r, a); // exponent is public and fixed
        a = multiply(a, a);
    }
    const auto rot = [](uint8_t b, unsigned n) { return uint8_t((b << n) | (b >> (8 - n))); };
    return uint8_t(r ^ rot(r, 1) ^ rot(r, 2) ^ rot(r, 3) ^ rot(r, 4) ^ 0x63);
}
static inline bool hardware_available() noexcept {
    return __builtin_cpu_supports("aes") && __builtin_cpu_supports("ssse3");
}
// AESENCLAST applies SubBytes and ShiftRows. Undo only ShiftRows so every
// output byte stays at the index of its input. No AES encryption is done here.
__attribute__((target("aes,ssse3")))
static inline void hardware(const uint8_t* in, uint8_t* out) noexcept {
    const auto inverse_shift = _mm_setr_epi8(0,13,10,7,4,1,14,11,8,5,2,15,12,9,6,3);
    const auto zero = _mm_setzero_si128();
    for (std::size_t i = 0; i < 512; i += 16) {
        const auto x = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + i));
        const auto y = _mm_shuffle_epi8(_mm_aesenclast_si128(x, zero), inverse_shift);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + i), y);
    }
}
static inline void fill(const uint8_t* in, uint8_t* out, bool use_hardware) noexcept {
    if (use_hardware) hardware(in, out);
    else for (std::size_t i = 0; i < 512; ++i) out[i] = subbyte(in[i]);
}
}} // namespace cifra::round_sbox
