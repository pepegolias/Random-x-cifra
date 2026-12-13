#pragma once
#include <cstdint>
// x86-64 hardware RNG plus an ordered, same-CPU TSC observation.
// Neither source constitutes a trust boundary against a hostile hypervisor.
extern "C" bool rx_salt_cpu_sample(uint8_t seed[32],uint64_t stamp[2]);
