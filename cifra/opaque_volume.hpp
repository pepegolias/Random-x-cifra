// Fixed-size authenticated wrapper for two separately sealed archives.
#pragma once
#include "aead.hpp"
#include <functional>
namespace cifra { namespace opaque {
constexpr size_t SLOTS=8,SALT_BYTES=32,EXTRA_BYTES=8+16;
constexpr size_t MAX_CAPACITY=(MAX_PLAIN-SALT_BYTES)/SLOTS-EXTRA_BYTES;
using Observer=std::function<void()>;
Bytes pack(const Bytes& a,const Bytes& credential_a,const Bytes& b,const Bytes& credential_b,
           size_t capacity,const rxsecure::Split& pepper,const Observer& check={});
bool unpack(const Bytes& volume,const Bytes& credential,const rxsecure::Split& pepper,
            Bytes& recovered,const Observer& check={});
}}
