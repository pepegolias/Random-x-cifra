#include "session_ratchet.hpp"
#include "argon2id_hash.hpp"
#include "crypto_runtime.hpp"
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace cifra { namespace {
using Digest=rxsecure::Array<uint8_t,64>;
void validate_id(const SessionId& id){
    if(std::all_of(id.begin(),id.end(),[](uint8_t x){return x==0;}))
        throw std::invalid_argument("Identificador de sessao ausente");
}
void append(Bytes& b,const char* label){
    const auto* p=reinterpret_cast<const uint8_t*>(label);
    b.insert(b.end(),p,p+std::strlen(label));
}
void put(Bytes& b,uint64_t n,unsigned size){
    for(unsigned i=size;i>0;--i)b.push_back(uint8_t(n>>((i-1)*8)));
}
Digest hmac(const rxsecure::Split& key,const uint8_t* data,size_t size){
    if(key.size()!=64)throw std::invalid_argument("Raiz de sessao deve ter 64 bytes");
    crypto::require();
    Digest raw{},zeros{},out{};
    key.xor_into(raw.data(),zeros.data(),0,raw.size());
    unsigned n=0;
    if(!HMAC(EVP_sha512(),raw.data(),int(raw.size()),data,size,out.data(),&n)||n!=out.size())
        throw std::runtime_error("Derivacao da sessao falhou");
    return out;
}
Digest hmac(const rxsecure::Split& key,const char* s){
    return hmac(key,reinterpret_cast<const uint8_t*>(s),std::strlen(s));
}
void install(rxsecure::Split& dst,Digest& bytes){
    dst.capture(bytes.data(),bytes.size());
}
Bytes context(const char* label,const SessionId& id,uint8_t direction,uint32_t interval,uint64_t sequence){
    Bytes b;append(b,label);
    b.insert(b.end(),id.begin(),id.end());
    b.push_back(direction);put(b,interval,4);put(b,sequence,8);
    return b;
}
Hash nonce(uint64_t sequence){
    Hash value{};
    // GCM uses challenge[0:12]. Distinct sequences have distinct nonces.
    for(unsigned i=0;i<8;++i)value[4+i]=uint8_t(sequence>>(56-i*8));
    return value;
}

using Pkey=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
using PkeyContext=std::unique_ptr<EVP_PKEY_CTX,decltype(&EVP_PKEY_CTX_free)>;
using MdContext=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
using Public=std::array<uint8_t,32>;
using Secret32=rxsecure::Array<uint8_t,32>;

void handshake_check(bool ok){
    if(!ok)throw std::runtime_error("Autenticacao da renovacao de sessao falhou");
}
Pkey signing_key(const rxsecure::Split& seed){
    if(seed.size()!=32)throw std::invalid_argument("Semente Ed25519 deve ter 32 bytes");
    crypto::require();
    Secret32 raw{},zero{};
    seed.xor_into(raw.data(),zero.data(),0,raw.size());
    Pkey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,raw.data(),raw.size()),EVP_PKEY_free);
    handshake_check(bool(key));return key;
}
Pkey ephemeral(){
    crypto::require();
    Secret32 raw{};
    rx_secure_random(raw.data(),raw.size());
    Pkey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519,nullptr,raw.data(),raw.size()),EVP_PKEY_free);
    handshake_check(bool(key));return key;
}
Public public_key(const Pkey& key){
    Public result{};size_t n=result.size();
    handshake_check(EVP_PKEY_get_raw_public_key(key.get(),result.data(),&n)==1&&n==result.size());
    return result;
}
Bytes with_label(Bytes data,const char* label){
    data.push_back(0);append(data,label);return data;
}
void sign(const Pkey& key,const Bytes& data,uint8_t* signature){
    MdContext ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);size_t n=64;
    handshake_check(ctx&&EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,key.get())==1&&
      EVP_DigestSign(ctx.get(),signature,&n,data.data(),data.size())==1&&n==64);
}
void verify(const Public& pub,const Bytes& data,const uint8_t* signature){
    Pkey key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,nullptr,pub.data(),pub.size()),EVP_PKEY_free);
    MdContext ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    handshake_check(key&&ctx&&EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,key.get())==1&&
      EVP_DigestVerify(ctx.get(),signature,64,data.data(),data.size())==1);
}
Bytes exchange_context(const SessionId& id,uint8_t direction,uint32_t interval,uint64_t sequence,
                       const SessionIdentity& initiator,const SessionIdentity& responder){
    if(initiator==responder||initiator==SessionIdentity{}||responder==SessionIdentity{})
        throw std::invalid_argument("Identidades Ed25519 independentes sao obrigatorias");
    auto info=context("RXC/SESSION/AUTH-REFRESH/X25519-ED25519-HKDF-SHA512/v1",id,direction,interval,sequence);
    info.insert(info.end(),initiator.begin(),initiator.end());
    info.insert(info.end(),responder.begin(),responder.end());
    return info;
}
void add(Bytes& data,const uint8_t* ptr,size_t size){
    data.insert(data.end(),ptr,ptr+size);
}
Bytes offer_message(Bytes binding,const uint8_t* ephemeral_public){
    add(binding,ephemeral_public,32);return with_label(std::move(binding),"initiator-offer");
}
Bytes answer_message(Bytes transcript,const uint8_t* ephemeral_public){
    add(transcript,ephemeral_public,32);return with_label(std::move(transcript),"responder-answer");
}
rxsecure::Split extract_shared(const Pkey& local,const uint8_t* peer,const Bytes& transcript){
    Pkey remote(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519,nullptr,peer,32),EVP_PKEY_free);
    PkeyContext ctx(EVP_PKEY_CTX_new(local.get(),nullptr),EVP_PKEY_CTX_free);
    Secret32 shared{},zero{};size_t size=shared.size();
    handshake_check(remote&&ctx&&EVP_PKEY_derive_init(ctx.get())==1&&
      EVP_PKEY_derive_set_peer(ctx.get(),remote.get())==1&&
      EVP_PKEY_derive(ctx.get(),shared.data(),&size)==1&&size==shared.size()&&
      CRYPTO_memcmp(shared.data(),zero.data(),shared.size())!=0);
    Digest salt{},out{};unsigned n=0;
    handshake_check(EVP_Digest(transcript.data(),transcript.size(),salt.data(),&n,EVP_sha512(),nullptr)==1&&n==salt.size());
    // RFC 5869 Extract with transcript hash as salt.
    handshake_check(HMAC(EVP_sha512(),salt.data(),int(salt.size()),
      shared.data(),shared.size(),out.data(),&n)!=nullptr&&n==out.size());
    rxsecure::Split prk(64);install(prk,out);return prk;
}
Digest expand(const rxsecure::Split& prk,const char* label){
    auto info=with_label(Bytes{},label);info.push_back(1); // one RFC 5869 Expand block
    return hmac(prk,info.data(),info.size());
}
SessionRefreshProof confirmation(const rxsecure::Split& prk,const char* label){
    auto full=expand(prk,label);SessionRefreshProof result{};
    std::copy_n(full.begin(),result.size(),result.begin());return result;
}
rxsecure::Split fresh_from_exchange(const rxsecure::Split& prk,const SessionId& id,uint64_t sequence){
    auto input=expand(prk,"argon2-fresh-root-input");
    rxsecure::Split secret(64);install(secret,input);
    return session_argon2_root(std::move(secret),id,sequence);
}
struct Step {
    rxsecure::Split next{64},key{32};
    explicit Step(const rxsecure::Split& root){
        auto payload=hmac(root,"payload");
        key.set(0,payload.data(),key.size());
        auto successor=hmac(root,"advance");
        install(next,successor);
    }
};
}}

namespace cifra {
struct SessionRatchet::RefreshState {
    enum class Phase { Offered, Answered, Confirmed };
    explicit RefreshState(Phase p):phase(p){}
    Phase phase;
    Pkey eph{nullptr,EVP_PKEY_free};
    Public peer{};
    Bytes transcript;
    rxsecure::Split prk{64};
    rxsecure::Split staged_root{64};
};
SessionIdentity session_refresh_identity(const rxsecure::Split& seed){
    return public_key(signing_key(seed));
}
SessionRatchet::~SessionRatchet()=default;

void SessionRatchet::refresh_boundary() const {
    if(broken_||!needs_refresh()||sequence_==UINT64_MAX)
        throw std::logic_error("Renovacao fora do ponto de sincronizacao");
}
SessionRefreshOffer SessionRatchet::begin_authenticated_refresh(const rxsecure::Split& seed,const SessionIdentity& peer){
    refresh_boundary();
    if(role_!=SessionRole::Send||refresh_state_)throw std::logic_error("Papel ou fase de renovacao invalida");
    auto signer=signing_key(seed);
    auto state=std::unique_ptr<RefreshState>(new RefreshState(RefreshState::Phase::Offered));
    state->peer=peer;
    state->transcript=exchange_context(id_,direction_,interval_,sequence_,public_key(signer),peer);
    state->eph=ephemeral();
    const auto pub=public_key(state->eph);
    SessionRefreshOffer packet{};
    std::copy(pub.begin(),pub.end(),packet.begin());
    sign(signer,offer_message(state->transcript,packet.data()),packet.data()+32);
    add(state->transcript,packet.data(),packet.size());
    refresh_state_=std::move(state);return packet;
}
SessionRefreshAnswer SessionRatchet::answer_authenticated_refresh(const SessionRefreshOffer& offer,
                                                const rxsecure::Split& seed,const SessionIdentity& peer){
    refresh_boundary();
    if(role_!=SessionRole::Receive||refresh_state_)throw std::logic_error("Papel ou fase de renovacao invalida");
    auto signer=signing_key(seed);
    auto transcript=exchange_context(id_,direction_,interval_,sequence_,peer,public_key(signer));
    verify(peer,offer_message(transcript,offer.data()),offer.data()+32);
    add(transcript,offer.data(),offer.size());
    auto eph=ephemeral();
    const auto pub=public_key(eph);
    SessionRefreshAnswer packet{};
    std::copy(pub.begin(),pub.end(),packet.begin());
    sign(signer,answer_message(transcript,packet.data()),packet.data()+32);
    add(transcript,packet.data(),96);
    auto state=std::unique_ptr<RefreshState>(new RefreshState(RefreshState::Phase::Answered));
    state->prk=extract_shared(eph,offer.data(),transcript);
    const auto proof=confirmation(state->prk,"responder-answer-proof");
    std::copy(proof.begin(),proof.end(),packet.begin()+96);
    refresh_state_=std::move(state);return packet;
}
SessionRefreshProof SessionRatchet::confirm_authenticated_refresh(const SessionRefreshAnswer& answer){
    refresh_boundary();
    if(!refresh_state_||refresh_state_->phase!=RefreshState::Phase::Offered)
        throw std::logic_error("Papel ou fase de renovacao invalida");
    auto& state=*refresh_state_;
    auto transcript=state.transcript;
    verify(state.peer,answer_message(transcript,answer.data()),answer.data()+32);
    add(transcript,answer.data(),96);
    auto prk=extract_shared(state.eph,answer.data(),transcript);
    const auto proof=confirmation(prk,"responder-answer-proof");
    handshake_check(CRYPTO_memcmp(proof.data(),answer.data()+96,proof.size())==0);
    auto root=fresh_from_exchange(prk,id_,sequence_);
    const auto reply=confirmation(prk,"initiator-confirmation");
    state.prk=std::move(prk);
    state.staged_root=std::move(root);
    state.eph.reset();state.transcript.clear();
    state.phase=RefreshState::Phase::Confirmed;
    return reply;
}
SessionRefreshProof SessionRatchet::accept_authenticated_refresh(const SessionRefreshProof& confirm){
    refresh_boundary();
    if(!refresh_state_||refresh_state_->phase!=RefreshState::Phase::Answered)
        throw std::logic_error("Papel ou fase de renovacao invalida");
    const auto& prk=refresh_state_->prk;
    const auto expected=confirmation(prk,"initiator-confirmation");
    handshake_check(CRYPTO_memcmp(expected.data(),confirm.data(),confirm.size())==0);
    auto root=fresh_from_exchange(prk,id_,sequence_);
    const auto acknowledgement=confirmation(prk,"responder-acknowledgement");
    install_refresh(root);
    refresh_state_.reset();
    return acknowledgement;
}
void SessionRatchet::finish_authenticated_refresh(const SessionRefreshProof& ack){
    refresh_boundary();
    if(!refresh_state_||refresh_state_->phase!=RefreshState::Phase::Confirmed)
        throw std::logic_error("Papel ou fase de renovacao invalida");
    const auto expected=confirmation(refresh_state_->prk,"responder-acknowledgement");
    handshake_check(CRYPTO_memcmp(expected.data(),ack.data(),ack.size())==0);
    install_refresh(refresh_state_->staged_root);
    refresh_state_.reset();
}

SessionId new_session_id(){
    SessionId id{};
    rx_secure_random(id.data(),id.size());
    validate_id(id);
    return id;
}
rxsecure::Split session_argon2_root(rxsecure::Split secret,const SessionId& id,uint64_t sequence){
    validate_id(id);
    if(secret.size()<32||secret.size()>1280||rxargon::binding())
        throw std::invalid_argument("Entrada Argon2id de sessao invalida");
    const auto salt=context("RXC/SESSION/ARGON2ID/v1",id,0,0,sequence);
    Digest derived{};
    rxargon::derive(nullptr,0,salt.data(),salt.size(),derived.data(),derived.size(),
                    rxargon::MEMORY_KIB,rxargon::PASSES,rxargon::effective_lanes(),nullptr,0,&secret);
    rxsecure::Split out(64);
    install(out,derived);
    return out;
}
SessionRatchet::SessionRatchet(rxsecure::Split argon2_root,const SessionId& id,uint8_t direction,
                               SessionRole role,uint32_t refresh_after)
    :id_(id),role_(role),direction_(direction),interval_(refresh_after){
    validate_id(id);
    if(direction>1||!interval_||(role!=SessionRole::Send&&role!=SessionRole::Receive))
        throw std::invalid_argument("Perfil de sessao invalido");
    const auto info=context("RXC/SESSION/INIT/v1",id_,direction_,interval_,0);
    auto digest=hmac(argon2_root,info.data(),info.size());
    install(root_,digest);
}
void SessionRatchet::ready(SessionRole role) const {
    if(broken_)throw std::logic_error("Sessao encerrada apos falha de envio");
    if(role_!=role)throw std::logic_error("Direcao de sessao invalida");
    if(sequence_==UINT64_MAX||needs_refresh())
        throw std::logic_error("Sessao precisa renovacao de entropia ou novo identificador");
}
void SessionRatchet::advance(rxsecure::Split next) noexcept {
    root_=std::move(next); // Split clears both allocations of the old root.
    ++sequence_;++since_refresh_;
}
SessionPacket SessionRatchet::seal(const Bytes& plaintext){
    ready(SessionRole::Send);
    if(plaintext.size()>MAX_PLAIN)throw std::invalid_argument("Pacote excede o limite");
    const auto aad=context("RXC/SESSION/DATA/v1",id_,direction_,interval_,sequence_);
    Step step(root_);
    SessionPacket packet;packet.sequence=sequence_;
    // Commit before the sole encryption attempt. On infrastructure error,
    // restart with a fresh authenticated session ID; never rewind this chain.
    advance(std::move(step.next));
    try {
        packet.ciphertext=aead_seal(step.key,nonce(packet.sequence),aad,plaintext,packet.tag);
    } catch(...) {
        root_.clear();broken_=true;
        throw;
    }
    return packet;
}
bool SessionRatchet::open(const SessionPacket& packet,Bytes& plaintext){
    ready(SessionRole::Receive);
    if(packet.sequence!=sequence_||packet.ciphertext.size()>MAX_PLAIN)return false;
    const auto aad=context("RXC/SESSION/DATA/v1",id_,direction_,interval_,sequence_);
    Step step(root_);
    Bytes candidate;
    if(!aead_open(step.key,nonce(packet.sequence),aad,packet.ciphertext,packet.tag,candidate))return false;
    advance(std::move(step.next));
    plaintext.swap(candidate);
    return true;
}
void SessionRatchet::refresh(rxsecure::Split fresh,uint64_t expected_sequence){
    refresh_boundary();
    if(refresh_state_||expected_sequence!=sequence_)
        throw std::logic_error("Renovacao fora do ponto de sincronizacao");
    install_refresh(fresh);
}
void SessionRatchet::install_refresh(const rxsecure::Split& fresh){
    const auto info=context("RXC/SESSION/REFRESH/v1",id_,direction_,interval_,sequence_);
    auto previous=hmac(root_,info.data(),info.size());
    auto mixed=hmac(fresh,previous.data(),previous.size());
    rxsecure::Split successor(64);
    install(successor,mixed);
    root_=std::move(successor);
    since_refresh_=0;
}
}
