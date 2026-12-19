#pragma once
#include "cifra.hpp"

namespace cifra { namespace pq {
constexpr size_t MASTER=1280, RECOVERY=32, SEED=64, PUBLIC=1568, CAPSULE=1568;
constexpr size_t HEADER=8+32+32+CAPSULE, WIRE=HEADER+MASTER+32;
Bytes public_key(const Bytes& seed);
Bytes wrap(const Bytes& master,const Bytes& recovery,const Bytes& recipient_public);
bool unwrap(const Bytes& wire,const Bytes& recovery,const Bytes& recipient_seed,Bytes& master);
}}
