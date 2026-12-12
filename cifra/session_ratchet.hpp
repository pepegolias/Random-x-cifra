// Ordered, in-memory, unidirectional session. Does not change RXCIFR15.
#pragma once
#include "aead.hpp"
#include <array>
#include <cstdint>

namespace cifra {
using SessionId=std::array<uint8_t,32>;
SessionId new_session_id();
enum class SessionRole { Send, Receive };
struct SessionPacket {
    uint64_t sequence=0;
    Bytes ciphertext;
    AeadTag tag{};
};

// Consume independent secret input, using the existing full Argon2id profile.
// For a reseed, supply the same authenticated fresh secret on both peers and
// bind the derivation to the current sequence. Use 0 for initial setup.
rxsecure::Split session_argon2_root(rxsecure::Split secret,const SessionId& id,uint64_t sequence);

// Single caller, no cloning, no serialization and no out-of-order queue.
// Use a fresh authenticated session ID, and separate direction (0 or 1)
// for the two directions. The two peers use the same interval per direction.
class SessionRatchet {
    rxsecure::Split root_{64};
    SessionId id_;
    SessionRole role_;
    uint8_t direction_;
    uint32_t interval_,since_refresh_=0;
    uint64_t sequence_=0;
    bool broken_=false;
    void ready(SessionRole role) const;
    void advance(rxsecure::Split next) noexcept;
public:
    explicit SessionRatchet(rxsecure::Split argon2_root,const SessionId& id,
                            uint8_t direction,SessionRole role,uint32_t refresh_after=1024);
    SessionRatchet(const SessionRatchet&)=delete;
    SessionRatchet& operator=(const SessionRatchet&)=delete;
    uint64_t sequence() const noexcept {return sequence_;}
    bool needs_refresh() const noexcept {return since_refresh_==interval_;}
    SessionPacket seal(const Bytes& plaintext);
    // False leaves the receiver state and output unchanged.
    bool open(const SessionPacket& packet,Bytes& plaintext);
    // Consumes a fresh Argon2 root available to both peers via an
    // independently authenticated/confidential exchange, not the old chain.
    void refresh(rxsecure::Split fresh_argon2_root,uint64_t expected_sequence);
};
}
