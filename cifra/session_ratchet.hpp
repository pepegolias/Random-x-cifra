// Ordered, in-memory, unidirectional session. Does not change RXCIFR15.
#pragma once
#include "aead.hpp"
#include <array>
#include <cstdint>
#include <memory>

namespace cifra {
using SessionId=std::array<uint8_t,32>;
SessionId new_session_id();
enum class SessionRole { Send, Receive };

using SessionIdentity=std::array<uint8_t,32>; // provisioned Ed25519 public key
using SessionRefreshOffer=std::array<uint8_t,96>;
using SessionRefreshAnswer=std::array<uint8_t,128>;
using SessionRefreshProof=std::array<uint8_t,32>;
SessionIdentity session_refresh_identity(const rxsecure::Split& ed25519_seed);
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
    struct RefreshState;
    std::unique_ptr<RefreshState> refresh_state_;
    void refresh_boundary() const;
    void install_refresh(const rxsecure::Split&);
    void ready(SessionRole role) const;
    void advance(rxsecure::Split next) noexcept;
public:
    explicit SessionRatchet(rxsecure::Split argon2_root,const SessionId& id,
                            uint8_t direction,SessionRole role,uint32_t refresh_after=1024);
    ~SessionRatchet();
    SessionRatchet(const SessionRatchet&)=delete;
    SessionRatchet& operator=(const SessionRatchet&)=delete;
    uint64_t sequence() const noexcept {return sequence_;}
    bool needs_refresh() const noexcept {return since_refresh_==interval_;}
    SessionPacket seal(const Bytes& plaintext);
    // False leaves the receiver state and output unchanged.
    bool open(const SessionPacket& packet,Bytes& plaintext);

    // Four messages over an ordered transport: offer (sender), answer
    // (receiver), confirmation (sender), acknowledgement (receiver).
    // Peer identities MUST have been provisioned independently of this
    // transport and of the original ratchet root.
    SessionRefreshOffer begin_authenticated_refresh(const rxsecure::Split& signing_seed,
                                                    const SessionIdentity& peer);
    SessionRefreshAnswer answer_authenticated_refresh(const SessionRefreshOffer&,
                                                      const rxsecure::Split& signing_seed,
                                                      const SessionIdentity& peer);
    SessionRefreshProof confirm_authenticated_refresh(const SessionRefreshAnswer&);
    SessionRefreshProof accept_authenticated_refresh(const SessionRefreshProof&);
    void finish_authenticated_refresh(const SessionRefreshProof&);
    // Consumes a fresh Argon2 root available to both peers via an
    // independently authenticated/confidential exchange, not the old chain.
    void refresh(rxsecure::Split fresh_argon2_root,uint64_t expected_sequence);
};
}
