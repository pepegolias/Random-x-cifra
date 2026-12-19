#pragma once
#include "secure_memory.hpp"
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>

namespace cifra { namespace signed_seed {
using Generation = std::array<uint8_t,16>;
using Challenge = std::array<uint8_t,32>;
using PublicKey = std::array<uint8_t,32>;
using Seed = rxsecure::Array<uint8_t,32>;
constexpr std::size_t REQUEST_BYTES = 56, SIGNED_BYTES = 88, RESPONSE_BYTES = 152;
// Internal: use a connected nonblocking socket and a checked public key.
void exchange(int fd, const PublicKey&, const Generation&, const Challenge&, Seed&,
              std::chrono::milliseconds timeout);
} }

// Returns false only if the provider has no configured public key.
// Once configured, an unavailable or invalid response prevents salting.
extern "C" bool rx_salt_signed_seed(const cifra::signed_seed::Generation&,
                                     const cifra::signed_seed::Challenge&,
                                     cifra::signed_seed::Seed&);
