#pragma once
#include "cifra.hpp"
namespace cifra {
// RXCIFR16: independent 256-bit ChaCha20 and HMAC-SHA512/256 keys.
Bytes pq_stream(const rxsecure::Split&,const Hash&,const Bytes&);
Hash pq_tag(const rxsecure::Split&,const Bytes& aad,const Bytes& secret_context,const Bytes& ciphertext);
using AeadTag = rxsecure::Array<uint8_t,16>;
// AES-256-GCM is an outer layer over the original CTR-FF ciphertext.
// The full canonical header is AAD; the 96-bit nonce is challenge[0:12].
Bytes aead_seal(const rxsecure::Split&,const Hash&,const Bytes&,const Bytes&,AeadTag&);
bool aead_open(const rxsecure::Split&,const Hash&,const Bytes&,const Bytes&,const AeadTag&,Bytes&);
}
