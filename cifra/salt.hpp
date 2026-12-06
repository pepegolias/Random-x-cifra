#pragma once
#include "cifra.hpp"
namespace cifra {
// Software sequence is augmented by a provisioned, pinned TPM2 NV counter.
// RXCIFR15 stores only the AES-256-KW wrapped salt in the authenticated header.
Salt hybrid_salt(const Salt& input, uint32_t day, uint32_t group,
                 uint32_t user, uint32_t sequence, bool salt_file=false);
using WrappedSalt=rxsecure::Array<uint8_t,1288>;
WrappedSalt wrap_salt(const Salt&,const rxsecure::Split& device_pepper);
Salt unwrap_salt(const WrappedSalt&,const rxsecure::Split& device_pepper);
}
