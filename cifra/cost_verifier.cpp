#include "cost_verifier.hpp"
#include "argon2id_hash.hpp"
#include "split_crypto.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace cifra { namespace costs {
namespace {
constexpr char MAGIC[]="RXCOST01";
constexpr size_t SALT=32,DIGEST=64,TAG=32,FIELDS=16+SALT,MAX_LAYERS=4;
constexpr uint32_t MAX_PASSES=16;
struct Layer {
    uint64_t epoch;
    uint32_t memory,passes;
    std::array<uint8_t,SALT> salt;
};
struct Record {
    std::vector<Layer> layers;
    Bytes digest;
};
void observe(const Observer& f){if(f)f();}
void policy(uint64_t epoch,uint32_t memory,uint32_t passes){
    // The present protected Matrix pool is capped at 1 GiB.
    if(!epoch||memory!=rxargon::MEMORY_KIB||passes<rxargon::PASSES||passes>MAX_PASSES)
        throw std::invalid_argument("Perfil de custo fora do intervalo permitido");
}
void add(Bytes& b,uint64_t value,unsigned width){
    while(width)b.push_back(uint8_t(value>>(8*--width)));
}
uint64_t take(const uint8_t*& p,unsigned width){
    uint64_t v=0;while(width--)v=(v<<8)|*p++;return v;
}
Bytes encode_layers(const std::vector<Layer>& layers){
    Bytes b(MAGIC,MAGIC+8);
    b.push_back(uint8_t(layers.size()));
    for(const auto& l:layers){
        add(b,l.epoch,8);add(b,l.memory,4);add(b,l.passes,4);
        b.insert(b.end(),l.salt.begin(),l.salt.end());
    }
    return b;
}
Bytes sign(const rxsecure::Split& pepper,const uint8_t* data,size_t size){
    if(pepper.size()!=32)throw std::invalid_argument("Pepper de verificacao invalido");
    const char label[]="RXC/COST-VERIFIER/AUTH/v1";
    const auto* p=reinterpret_cast<const uint8_t*>(label);
    auto raw=rxsecure::hmac_blake2b(pepper,p,sizeof(label)-1);
    rxsecure::Split auth(64);auth.capture(raw.data(),raw.size());
    return rxsecure::hmac_blake2b(auth,data,size);
}
Bytes encode(const Record& r,const rxsecure::Split& pepper){
    auto b=encode_layers(r.layers);
    b.insert(b.end(),r.digest.begin(),r.digest.end());
    const auto tag=sign(pepper,b.data(),b.size());
    b.insert(b.end(),tag.begin(),tag.begin()+TAG);
    return b;
}
Record parse(const Bytes& b,const rxsecure::Split& pepper){
    if(b.size()<9+DIGEST+TAG||b.size()>MAX_RECORD||std::memcmp(b.data(),MAGIC,8))
        throw std::invalid_argument("Registro de custo invalido");
    const size_t count=b[8];
    if(!count||count>MAX_LAYERS||b.size()!=9+count*FIELDS+DIGEST+TAG)
        throw std::invalid_argument("Registro de custo invalido");
    const size_t signed_size=b.size()-TAG;
    const auto tag=sign(pepper,b.data(),signed_size);
    if(!equal(tag.data(),b.data()+signed_size,TAG))
        throw std::invalid_argument("Registro de custo nao autenticado");
    Record r;
    const auto* p=b.data()+9;
    for(size_t i=0;i<count;++i){
        Layer l{};l.epoch=take(p,8);l.memory=uint32_t(take(p,4));l.passes=uint32_t(take(p,4));
        policy(l.epoch,l.memory,l.passes);
        if(i&&(l.epoch<=r.layers.back().epoch||l.passes<=r.layers.back().passes))
            throw std::invalid_argument("Sequencia de custos invalida");
        std::copy_n(p,SALT,l.salt.begin());p+=SALT;
        r.layers.push_back(l);
    }
    r.digest.assign(p,p+DIGEST);return r;
}
Bytes derive(const Bytes& input,const Layer& l,size_t depth,
             const rxsecure::Split& pepper,const Observer& check){
    observe(check);
    const char label[]="RXC/COST-VERIFIER/LAYER/v1";
    const auto* p=reinterpret_cast<const uint8_t*>(label);
    Bytes salt(p,p+sizeof(label)-1);
    add(salt,l.epoch,8);add(salt,l.memory,4);add(salt,l.passes,4);add(salt,depth,1);
    salt.insert(salt.end(),l.salt.begin(),l.salt.end());
    Bytes digest(DIGEST);
    if(rxargon::binding())throw std::invalid_argument("Verificador requer contexto independente");
    rxargon::derive(input.data(),input.size(),salt.data(),salt.size(),digest.data(),digest.size(),
                    l.memory,l.passes,rxargon::LANES,nullptr,0,&pepper);
    observe(check);
    return digest;
}
Layer layer(uint64_t epoch,uint32_t passes){
    Layer l{};l.epoch=epoch;l.memory=rxargon::MEMORY_KIB;l.passes=passes;
    policy(l.epoch,l.memory,l.passes);rx_secure_random(l.salt.data(),l.salt.size());return l;
}
void input(const Bytes& s,const rxsecure::Split& pepper){
    if(s.empty()||s.size()>1280||pepper.size()!=32)
        throw std::invalid_argument("Credencial de verificacao invalida");
}
}
Bytes create(const Bytes& secret,uint64_t epoch,uint32_t passes,const rxsecure::Split& pepper,const Observer& check){
    input(secret,pepper);
    Record r;const auto next=layer(epoch,passes);
    r.digest=derive(secret,next,0,pepper,check);
    r.layers.push_back(next);return encode(r,pepper);
}
Bytes upgrade(const Bytes& old,uint64_t epoch,uint32_t passes,const rxsecure::Split& pepper,const Observer& check){
    auto r=parse(old,pepper);
    if(r.layers.size()==MAX_LAYERS||epoch<=r.layers.back().epoch||passes<=r.layers.back().passes)
        throw std::invalid_argument("Upgrade deve elevar custo e epoca dentro do limite de camadas");
    const auto next=layer(epoch,passes);
    auto digest=derive(r.digest,next,r.layers.size(),pepper,check);
    r.digest.swap(digest);r.layers.push_back(next);return encode(r,pepper);
}
bool verify(const Bytes& verifier,const Bytes& secret,uint64_t epoch_floor,
            const rxsecure::Split& pepper,const Observer& check){
    input(secret,pepper);
    const auto r=parse(verifier,pepper);
    if(!epoch_floor||r.layers.back().epoch<epoch_floor)return false;
    auto digest=derive(secret,r.layers.front(),0,pepper,check);
    for(size_t i=1;i<r.layers.size();++i){
        auto next=derive(digest,r.layers[i],i,pepper,check);
        digest.swap(next);
    }
    return equal(digest.data(),r.digest.data(),DIGEST);
}
Profile inspect(const Bytes& verifier,const rxsecure::Split& pepper){
    const auto r=parse(verifier,pepper);
    return {r.layers.back().epoch,r.layers.back().passes};
}
uint32_t recommend(uint32_t passes,uint64_t measured_ms,uint64_t budget_ms){
    policy(1,rxargon::MEMORY_KIB,passes);
    if(!measured_ms||!budget_ms||budget_ms>60000)
        throw std::invalid_argument("Janela de benchmark invalida");
    // Conservative one-step estimate; a slow run can never lower the floor.
    return passes<MAX_PASSES && measured_ms<=budget_ms/2 ? passes+1 : passes;
}
}}
