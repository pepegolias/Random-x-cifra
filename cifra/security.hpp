#pragma once
#include "split_crypto.hpp"
#include <cstdint>
namespace cifra {
struct Envelope;
constexpr uint32_t SUITE=5,SCHEMA=15,ARGON_VERSION=0x13,POW_BITS=16;
constexpr size_t POLICY_BODY_SIZE=64,POLICY_SIZE=128;
struct Policy {
    uint64_t epoch=0;
    uint32_t lanes=4,cache_lanes=4;
    rxsecure::Array<uint8_t,64> signature;
    rxsecure::Bytes body() const;
    rxsecure::Bytes serialize() const;
    static Policy parse(const rxsecure::Bytes& bytes);
};
struct Authority {
    rxsecure::Array<uint8_t,32> secret,pub;
};
Authority authority_generate();
Policy sign_policy(uint64_t epoch,const rxsecure::Array<uint8_t,32>& seed,uint32_t lanes=0);
bool policy_signature(const Policy&,const uint8_t* public_key);
void provision(const rxsecure::Array<uint8_t,32>& public_key,const Policy& policy,
               const rxsecure::Array<uint8_t,32>& pepper);
void advance_policy(const Policy& policy);
// Production construction has exactly one provider: the Linux per-UID keyring.
// No plaintext pepper file, environment variable, or unpeppered fallback.
class Access {
    rxsecure::Split pepper_{32};
    Policy policy_;
    rxsecure::Array<uint8_t,32> authority_;
public:
    Access();
    const rxsecure::Split& pepper() const {return pepper_;}
    const Policy& policy() const {return policy_;}
    void validate(const Policy& candidate) const;
};
bool verify_pow(const Envelope& e);
void prepare_gate(Envelope& e,const Access& access);
void verify_gate(const Envelope& e,const Access& access);
}
