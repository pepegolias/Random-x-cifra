#pragma once
#include <cstddef>
#include <cstdint>
#include <sys/types.h>

constexpr std::size_t RX_SALT_VM_ID_BYTES = 16;
// -1: platform state not verified; 0: native; 1: kernel provided VMGenID.
extern "C" int rx_salt_generation_id(std::uint8_t id[RX_SALT_VM_ID_BYTES]);
// Direct blocking kernel CSPRNG read, not userspace or cached PRNG state.
extern "C" ssize_t rx_salt_read_entropy(void*, std::size_t);
