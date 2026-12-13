#ifndef RX_ARGON2_ALU_CHECK_HPP
#define RX_ARGON2_ALU_CHECK_HPP

#include <cstdint>
#include <limits>
#include <stdexcept>

namespace rxargon { namespace alu32 {
inline void check(bool match) {
    if (!match) throw std::runtime_error("Sonda aritmetica da CPU falhou (#32)");
}

// Public known-answer tests. Volatile operands and intermediate results keep
// both execution paths alive in an optimized build. This is a fault tripwire,
// not a measurement of voltage, a firmware check, or a proof of stability.
inline void require() {
    static_assert(std::numeric_limits<double>::is_iec559 &&
                  std::numeric_limits<double>::digits >= 53, "IEEE binary64 is required");
    volatile uint64_t a = UINT64_C(0xffffffff00000001);
    volatile uint64_t b = UINT64_C(0x00000000ffffffff);
    volatile uint64_t c = a + b;
    volatile uint64_t d = a * b;
    check(c == 0 && c + UINT64_C(1) == 1 &&
          d + b == UINT64_C(0x00000002fffffffe));

    const volatile int32_t x[3][3] = {{65537,-4093,17},{-32771,257,4099},{1021,65521,-31337}};
    const volatile int32_t y[3][3] = {{65519,251,-65521},{7,16381,257},{-8191,-13,509}};
    constexpr int64_t expected[3][3] = {
        {4293750805LL,-50597867LL,-4295093025LL},
        {-2180696259LL,-4068891LL,2149341131LL},
        {324034913LL,1073963153LL,-66008577LL},
    };
    // All products and partial sums are exactly representable in binary64.
    for (unsigned i = 0; i < 3; ++i)
        for (unsigned j = 0; j < 3; ++j) {
            volatile int64_t integer = 0;
            volatile double floating = 0;
            for (unsigned k = 0; k < 3; ++k) {
                const int32_t lhs = x[i][k], rhs = y[k][j];
                volatile int64_t ip = int64_t(lhs) * int64_t(rhs);
                volatile double fp = double(lhs) * double(rhs);
                integer = integer + ip;
                floating = floating + fp;
            }
            check(integer == expected[i][j] && floating == double(expected[i][j]));
        }
}
}}
#endif
