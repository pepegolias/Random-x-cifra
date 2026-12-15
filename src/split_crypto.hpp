// BLAKE2b/HMAC/HKDF that consume XOR shares without an unmasked key buffer.
#pragma once
#include "split_memory.hpp"
namespace rxsecure {
class SplitBlake {
    Array<uint64_t,8> h_;
    Split buffer_;
    uint64_t count_=0, high_=0;
    size_t used_=0, output_;
    bool finished_=false;
    void compress(bool last);
    void add_count(size_t n);
public:
    explicit SplitBlake(size_t output=64);
    void update(const uint8_t* p,size_t n);
    void update(const Split& s,size_t offset,size_t n);
    Bytes finish();
    SplitBlake(const SplitBlake&)=delete;
    SplitBlake& operator=(const SplitBlake&)=delete;
};
Bytes split_blake_long(const Split& input,size_t output);
Bytes hmac_blake2b(const Split& key,const uint8_t* input,size_t size);
// HMAC uses unkeyed BLAKE2b-512, NOT BLAKE2b's native keyed mode.
// RFC 5869 section 2.3; no Extract: caller supplies an Argon2id PRK/KDK.
Split hkdf_expand(const Split& prk,const uint8_t* info,size_t info_size,size_t length);
// Experimental RXCIFR18 derivation. Role and index enter the first full
// BLAKE2b block, before the complete 1280-byte secret is streamed in shares.
enum class WideRole : uint8_t { root=1, kdk=2, dek=3, mac=4, aead=5 };
using WideNonce = std::array<uint8_t,32>;
Split derive_wide_v18(WideRole role,const Split& secret,const WideNonce& nonce,
                      const uint8_t* context,size_t size);
struct DerivedKeys {
    Split dek{1280};
    Split mac{32};
    Split aead{32};
};
// Consumes KDK and destroys it before returning, including exception paths.
DerivedKeys partition_keys(Split&& kdk,const uint8_t* context,size_t size);
DerivedKeys partition_keys_v18(Split&& kdk,const WideNonce& nonce,
                               const uint8_t* context,size_t size);
}
