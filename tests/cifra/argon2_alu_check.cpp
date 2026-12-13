#include "argon2_alu_check.hpp"
#include <cfenv>
#include <cstdio>

int main() {
    const int original = std::fegetround();
    for (int mode : {FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO}) {
        if (std::fesetround(mode)) return 1;
        rxargon::alu32::require();
    }
    if (std::fesetround(original)) return 1;
    try {
        rxargon::alu32::check(false);  // Failure contract, not physical fault injection.
        return 1;
    } catch (const std::runtime_error&) {}
    std::puts("PASS: public ALU vectors in four rounding modes and rejection path");
}
