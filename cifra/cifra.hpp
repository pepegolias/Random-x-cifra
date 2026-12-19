// Cifra integration, 2026. New integration code: BSD-3-Clause (see LICENSE-CIFRA).
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include <atomic>
#include <functional>
#include <mutex>
#include "secure_memory.hpp"
#include "split_crypto.hpp"
#include "security.hpp"
#include "dma_watch.hpp"

namespace cifra {
using Bytes = rxsecure::Bytes;
using Key = rxsecure::Array<uint8_t, 1280>;
using SecretKey = rxsecure::Split;
using Salt = Key;
using Target = rxsecure::Array<uint8_t, 1280>;
using Block = rxsecure::Array<uint8_t, 1024>;
using RoundKey = rxsecure::Array<uint8_t, 16>;
using Hash = rxsecure::Array<uint8_t, 32>;
using IV = Block;
constexpr uint32_t MEMORY_KIB = 1048576, PASSES = 4, LANES = 4, ROUNDS = 320;
constexpr size_t HEADER_SIZE = 2560, IV_ASSIGNMENT_SIZE = 1044, MAX_PLAIN = 64 * 1024 * 1024;
constexpr size_t MAX_PAYLOAD = MAX_PLAIN + 1024;
constexpr uint32_t FORMAT_VERSION = 15, PQ_FORMAT_VERSION = 16, GRAPH_FORMAT_VERSION = 17,
                   WIDE_FORMAT_VERSION = 18, AES_EXPANSION_FORMAT_VERSION = 19;
constexpr bool wide_format(uint32_t version) {
    return version==WIDE_FORMAT_VERSION||version==AES_EXPANSION_FORMAT_VERSION;
}
constexpr size_t WIDE_HEADER_SIZE = HEADER_SIZE + 2 * std::tuple_size<rxsecure::WideNonce>::value;
constexpr size_t MAX_ENVELOPE = WIDE_HEADER_SIZE + MAX_PAYLOAD + 32;
constexpr size_t header_size(uint32_t version) {
    return wide_format(version)?WIDE_HEADER_SIZE:HEADER_SIZE;
}
constexpr bool graph_format(uint32_t version) {
    return version==GRAPH_FORMAT_VERSION||wide_format(version);
}
static_assert(MEMORY_KIB>=65536 && PASSES>=4 && LANES>=1,"Security floor");

void wipe(void* data, size_t size) noexcept;
uint64_t load64(const uint8_t* p);
void store64(uint8_t* p, uint64_t value);
bool equal(const uint8_t* a, const uint8_t* b, size_t size);
Hash hash(const char* domain, const uint8_t* data, size_t size);

// RFC 9106 sections 3.3, 3.5 and 3.6. P1024 applies P to rows, then columns.
Bytes blake_long(const uint8_t* data, size_t size, size_t output_size);
Block permute1024(const Block& input);
Block compress1024(const Block& x, const Block& y);
// Initial BLAKE2b/H' + RFC compression, without the Argon2 memory matrix.
// All 1280 bytes of K and s enter separate length-delimited fields.
Key initial_state(const SecretKey& key, const Salt& salt);
Key initial_state_v18(const SecretKey& key,const Salt& salt,const rxsecure::WideNonce& nonce);

// Generic internal KDF also used for independent tests; containers fix all costs.
void argon2id(const uint8_t* key, size_t key_size, const uint8_t* salt,
             size_t salt_size, uint8_t* out, size_t out_size,
             uint32_t memory = MEMORY_KIB, uint32_t passes = PASSES,
             uint32_t lanes = LANES);

class Cipher : public rxsecure::Object {
    mutable std::recursive_timed_mutex dma_mutex_;
    mutable std::atomic<bool> revoked_{false};
    mutable rxplatform::DmaWatch dma_watch_;
    mutable rxsecure::Split keys_{ROUNDS*16};
    mutable rxsecure::Split masks_{ROUNDS*1024};
    mutable rxsecure::Split input_mask_{1024};
    const bool aes_expansion_;
    const bool aes_subbytes_hw_;
    void check_dma() const;
    std::unique_lock<std::recursive_timed_mutex> lock_dma() const;
    friend Bytes ctr(const Cipher&,const IV&,const Bytes&);
public:
    // Low-level permutation, not a file-decryption API. Requires post-RandomX M.
    explicit Cipher(const SecretKey& material); // historical low-level behavior
    Cipher(const SecretKey& material,uint32_t archive_version);
    ~Cipher();
    Block encrypt(Block input) const;
    Block decrypt(Block input) const;
    // r = counter XOR input_mask; z = Feistel(P1024(r)); stream = z XOR r.
    // The feed-forward result is NOT claimed to be an invertible permutation.
    Block stream(const Block& counter) const;
    const rxsecure::Split& round_key_shares() const { return keys_; }
};

// Three logical levels ONLY: daily root -> group -> individual user.
// This is an IV-derivation extension of the RFC 2627 tree topology, not its
// complete key-distribution/revocation protocol. IVs do not authorize users.
struct IvAssignment {
    uint32_t day = 0, group = 0, user = 0;
    IV base{};
    Bytes serialize() const;
    static IvAssignment parse(const Bytes& data);
};
bool valid_day(uint32_t day);
uint32_t parse_day(const std::string& iso_date);
IvAssignment derive_user_iv(const IV& daily_root, uint32_t day,
                            uint32_t group, uint32_t user);
IV message_iv(const IvAssignment& assignment, uint32_t sequence);
// 1024-byte counter: counter_j = IV + j + 1 mod 2^8192, big endian.
// CTR-style XOR using Cipher::stream; custom construction, not GCM/GHASH.
Bytes ctr(const Cipher& cipher, const IV& iv, const Bytes& input);

struct Envelope {
    uint32_t version = FORMAT_VERSION;
    uint64_t plain_size = 0; // Payload length after optional authenticated padding.
    bool padded = false;
    bool gpu_stream29 = false;
    Salt salt{};
    // Only the wrapped salt is serialized. salt is transient input to seal.
    rxsecure::Array<uint8_t,1288> salt_box{};
    Hash challenge{}, tag{};
    rxsecure::Array<uint8_t,16> aead_tag{};
    uint32_t day = 0, group = 0, user = 0, sequence = 0;
    IV iv{};
    Policy policy;
    rxsecure::WideNonce root_nonce{}, kdk_nonce{}; // public, authenticated; v18 and v19
    uint64_t pow_nonce=0;
    Hash gate{};
    Bytes ciphertext;
    Bytes base() const;
    Bytes serialize() const;
    static Envelope parse(const Bytes& data);
};

Bytes work_block(const Envelope& envelope);
struct SealNonces {
    rxsecure::WideNonce root, kdk;
};
// Callers supply two fresh public nonces for the wide formats for each seal. The CLI
// requests both from csprng.xyz; the library never requests them itself.
// A fresh salt/challenge and external IV assignment are also mandatory.
// API callers must allocate a unique sequence for each assignment; the CLI
// does so in a locked, durable external journal, including failed encryptions.
// The target is returned separately, only on success; keep it secret.
// K*, raw RandomX output and M are transient and never serialized.
Envelope seal(Envelope envelope, const SecretKey& key, const Bytes& plain,
              Target& secret_target, const IvAssignment& assignment,
              uint32_t sequence, const Access& access, const SealNonces& nonces,
              bool portable = false, const std::function<void()>& check = {});
// Requires both external credentials; always recomputes Argon2id and RandomX.
// Target comparison and authentication precede all plaintext recovery.
// On false, `plain` is untouched. Target is a derived credential, not an
// independent factor: someone with K and access to the pepper can recompute it.
bool unlock(const Envelope& envelope, const SecretKey& key, const Target& secret_target,
            Bytes& plain, const Access& access, bool portable = false);
bool unlock(const Envelope&,const SecretKey&,const Target&,Bytes&,const Access&,bool,
            const std::function<void()>&);
}
