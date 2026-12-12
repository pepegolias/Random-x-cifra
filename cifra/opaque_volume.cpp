#include "opaque_volume.hpp"
#include "argon2id_hash.hpp"
#include "split_crypto.hpp"
#include <algorithm>
#include <stdexcept>
#include <cstring>

namespace cifra { namespace opaque {
namespace {
void observe(const Observer& check){if(check)check();}
void check_credential(const Bytes& c,const rxsecure::Split& pepper) {
    if(c.empty()||c.size()>1280||pepper.size()!=32||rxargon::binding())
        throw std::invalid_argument("Perfil de credencial do volume invalido");
}
Bytes context(const uint8_t* salt,size_t record,size_t index){
    const char label[]="RXC/OPAQUE/RECORD/v1";
    const auto* p=reinterpret_cast<const uint8_t*>(label);
    Bytes out(p,p+sizeof(label)-1);
    out.insert(out.end(),salt,salt+SALT_BYTES);
    for(unsigned i=8;i>0;--i)out.push_back(uint8_t(uint64_t(record)>>(8*(i-1))));
    out.push_back(uint8_t(index));
    return out;
}
Hash nonce(size_t index){
    Hash n{};n[11]=uint8_t(index);return n;
}
struct Keys {
    rxsecure::Split aead{32};
    size_t first,second;
    Keys(const Bytes& c,const uint8_t* salt,const rxsecure::Split& pepper,const Observer& check) {
        observe(check);
        const char label[]="RXC/OPAQUE/ARGON2ID/v1";
        const auto* p=reinterpret_cast<const uint8_t*>(label);
        Bytes domain(p,p+sizeof(label)-1);domain.insert(domain.end(),salt,salt+SALT_BYTES);
        rxsecure::Array<uint8_t,64> raw{};
        rxargon::derive(c.data(),c.size(),domain.data(),domain.size(),raw.data(),raw.size(),
                        rxargon::MEMORY_KIB,rxargon::PASSES,rxargon::LANES,nullptr,0,&pepper);
        observe(check);
        rxsecure::Split root(raw.size());root.capture(raw.data(),raw.size());
        const auto pos=reinterpret_cast<const uint8_t*>("RXC/OPAQUE/POSITION/v1");
        const auto enc=reinterpret_cast<const uint8_t*>("RXC/OPAQUE/AEAD/v1");
        const auto location=rxsecure::hmac_blake2b(root,pos,std::strlen(reinterpret_cast<const char*>(pos)));
        aead=rxsecure::hkdf_expand(root,enc,std::strlen(reinterpret_cast<const char*>(enc)),aead.size());
        first=location[0]%SLOTS;
        second=(first+1+location[1]%(SLOTS-1))%SLOTS;
    }
};
void store(Bytes& volume,size_t record,size_t slot,const Bytes& data,const Keys& k,const Observer& check){
    Bytes padded(record-16,0);
    for(unsigned i=0;i<8;++i)padded[i]=uint8_t(uint64_t(data.size())>>(56-i*8));
    std::copy(data.begin(),data.end(),padded.begin()+8);
    observe(check);
    const auto aad=context(volume.data(),record,slot);
    AeadTag tag{};
    auto ciphertext=aead_seal(k.aead,nonce(slot),aad,padded,tag);
    auto dst=volume.begin()+SALT_BYTES+slot*record;
    std::copy(ciphertext.begin(),ciphertext.end(),dst);
    std::copy(tag.begin(),tag.end(),dst+ciphertext.size());
    observe(check);
}
}
Bytes pack(const Bytes& a,const Bytes& ca,const Bytes& b,const Bytes& cb,
           size_t capacity,const rxsecure::Split& pepper,const Observer& check){
    check_credential(ca,pepper);check_credential(cb,pepper);
    if(!capacity||capacity>MAX_CAPACITY||a.size()>capacity||b.size()>capacity||
       (ca.size()==cb.size()&&equal(ca.data(),cb.data(),ca.size())))
        throw std::invalid_argument("Capacidade ou credenciais do volume invalidas");
    const size_t record=capacity+EXTRA_BYTES;
    Bytes result(SALT_BYTES+SLOTS*record);
    for(size_t i=0;i<result.size();) {
        observe(check);
        const size_t count=std::min<size_t>(65536,result.size()-i);
        rx_secure_random(result.data()+i,count);i+=count;
    }
    const Keys ka(ca,result.data(),pepper,check),kb(cb,result.data(),pepper,check);
    store(result,record,ka.first,a,ka,check);
    store(result,record,kb.first!=ka.first?kb.first:kb.second,b,kb,check);
    return result;
}
bool unpack(const Bytes& volume,const Bytes& credential,const rxsecure::Split& pepper,
            Bytes& recovered,const Observer& check){
    check_credential(credential,pepper);
    if(volume.size()<=SALT_BYTES+SLOTS*EXTRA_BYTES||volume.size()>MAX_PLAIN||
       (volume.size()-SALT_BYTES)%SLOTS)return false;
    const size_t record=(volume.size()-SALT_BYTES)/SLOTS,capacity=record-EXTRA_BYTES;
    const Keys k(credential,volume.data(),pepper,check);
    unsigned good=0;
    Bytes found;
    for(size_t slot:{k.first,k.second}){
        observe(check);
        const auto start=volume.begin()+SALT_BYTES+slot*record;
        Bytes ciphertext(start,start+record-16),plain;
        AeadTag tag{};
        std::copy_n(start+record-16,tag.size(),tag.begin());
        const auto aad=context(volume.data(),record,slot);
        if(!aead_open(k.aead,nonce(slot),aad,ciphertext,tag,plain))continue;
        uint64_t size=0;
        for(unsigned i=0;i<8;++i)size=(size<<8)|plain[i];
        if(size>capacity)return false;
        ++good;
        found.assign(plain.begin()+8,plain.begin()+8+size_t(size));
    }
    observe(check);
    if(good!=1)return false;
    recovered.swap(found);
    return true;
}
}}
