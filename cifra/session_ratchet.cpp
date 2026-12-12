#include "session_ratchet.hpp"
#include "argon2id_hash.hpp"
#include "crypto_runtime.hpp"
#include <openssl/hmac.h>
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
    if(broken_||!needs_refresh()||expected_sequence!=sequence_||sequence_==UINT64_MAX)
        throw std::logic_error("Renovacao fora do ponto de sincronizacao");
    const auto info=context("RXC/SESSION/REFRESH/v1",id_,direction_,interval_,sequence_);
    auto previous=hmac(root_,info.data(),info.size());
    auto mixed=hmac(fresh,previous.data(),previous.size());
    rxsecure::Split successor(64);
    install(successor,mixed);
    root_=std::move(successor);
    since_refresh_=0;
}
}
