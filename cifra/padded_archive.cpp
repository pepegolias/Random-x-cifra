#include "padded_archive.hpp"
#include "aead.hpp"
#include "split_crypto.hpp"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace cifra { namespace padding {
namespace {
constexpr char Magic[]="RXPAD001";
struct Keys { rxsecure::Split enc{32}, mac{32}; };
Keys keys(const Bytes& secret,const Bytes& header){
    if(secret.size()!=32)throw std::invalid_argument("Chave de padding deve ter 32 bytes aleatorios independentes");
    rxsecure::Split master(32);master.set(0,secret.data(),secret.size());
    constexpr char domain[]="RXC/PADDING/KEYS/v1";
    Bytes info(domain,domain+sizeof(domain));
    info.insert(info.end(),header.begin(),header.end());
    auto digest=rxsecure::hmac_blake2b(master,info.data(),info.size());
    rxsecure::Split root(64);root.capture(digest.data(),digest.size());
    auto expanded=rxsecure::hkdf_expand(root,info.data(),info.size(),64);
    Keys out;out.enc.copy(0,expanded,0,32);out.mac.copy(0,expanded,32,32);return out;
}
Hash challenge(const Bytes& h){Hash result{};std::copy_n(h.begin()+8,32,result.begin());return result;}
}
Bytes pack(const Bytes& archive,const Bytes& secret,size_t bucket_mib){
    if(archive.size()>MAX_PLAIN-8||bucket_mib>MAX_PLAIN/Bucket)
        throw std::invalid_argument("Arquivo acima do limite do pacote");
    (void)Envelope::parse(archive);
    const size_t length=archive.size()+8;
    const size_t capacity=bucket_mib?bucket_mib*Bucket:((length+Bucket-1)/Bucket)*Bucket;
    if(length>capacity)throw std::invalid_argument("Bucket insuficiente");
    Bytes header(Header);
    std::copy_n(Magic,8,header.begin());rx_secure_random(header.data()+8,32);
    auto k=keys(secret,header);
    Bytes hidden(capacity);
    store64(hidden.data(),archive.size());
    std::copy(archive.begin(),archive.end(),hidden.begin()+8);
    rx_secure_random(hidden.data()+length,capacity-length);
    auto encrypted=pq_stream(k.enc,challenge(header),hidden);
    const auto tag=pq_tag(k.mac,header,{},encrypted);
    header.insert(header.end(),encrypted.begin(),encrypted.end());
    header.insert(header.end(),tag.begin(),tag.end());return header;
}
bool unpack(const Bytes& packed,const Bytes& secret,Bytes& archive){
    if(packed.size()<Header+Bucket+Tag||packed.size()>MaxWire||
       (packed.size()-Header-Tag)%Bucket||std::memcmp(packed.data(),Magic,8))return false;
    Bytes header(packed.begin(),packed.begin()+Header);
    auto k=keys(secret,header);
    Bytes ciphertext(packed.begin()+Header,packed.end()-Tag);
    const auto tag=pq_tag(k.mac,header,{},ciphertext);
    if(!equal(tag.data(),packed.data()+packed.size()-Tag,Tag))return false;
    auto plain=pq_stream(k.enc,challenge(header),ciphertext);
    const uint64_t size=load64(plain.data());
    if(size>plain.size()-8)return false;
    Bytes candidate(plain.begin()+8,plain.begin()+8+size_t(size));
    try{(void)Envelope::parse(candidate);}catch(const std::exception&){return false;}
    archive.swap(candidate);return true;
}
}}
