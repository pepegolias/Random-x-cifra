// BSD-3-Clause; native RIFF/WAVE transport for RXCIFR15–19.
#pragma once
#include "cifra.hpp"
#include <functional>

namespace cifra { namespace wav {
constexpr size_t max_cover = 64 * 1024 * 1024;
using Check = std::function<void()>;
bool is_riff(const Bytes&);
void require_capacity(const Bytes& cover,size_t inner_bytes,const Check&);
Bytes pack(Bytes cover,const Bytes& inner,const SecretKey&,const Target&,
           const rxsecure::Split& pepper,const Check&);
Bytes unpack(const Bytes& cover,const SecretKey&,const Target&,
             const rxsecure::Split& pepper,const Check&);
} }
