#include "pq_transport.hpp"
#include "aead.hpp"
#include "argon2id_hash.hpp"
#include "crypto_runtime.hpp"
#include "split_crypto.hpp"
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <algorithm>
#include <cstring>
#include <memory>
#include <stdexcept>

namespace cifra { namespace pq {
namespace {
constexpr char alg[]="ML-KEM-1024", magic[]="RXKEM001";
constexpr size_t SALT_AT=8, NONCE_AT=40, CAP_AT=72;
using Key=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
using Ctx=std::unique_ptr<EVP_PKEY_CTX,decltype(&EVP_PKEY_CTX_free)>;
void require(bool ok){if(!ok)throw std::runtime_error("Transporte ML-KEM recusado");}
Key private_key(const Bytes& seed){
    require(seed.size()==SEED);crypto::require();
    Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr,alg,"provider=default"),EVP_PKEY_CTX_free);
    require(bool(ctx)&&EVP_PKEY_keygen_init(ctx.get())==1);
    OSSL_PARAM params[]={
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED,const_cast<uint8_t*>(seed.data()),seed.size()),
        OSSL_PARAM_construct_end()};
    require(EVP_PKEY_CTX_set_params(ctx.get(),params)==1);
    EVP_PKEY* raw=nullptr;const int ok=EVP_PKEY_generate(ctx.get(),&raw);
    Key key(raw,EVP_PKEY_free);require(ok==1&&bool(key));return key;
}
struct Keys {
    rxsecure::Split enc{32},mac{32};
};
Keys keys(const Bytes& recovery,const Hash& kem,const Bytes& header){
    if(recovery.size()!=RECOVERY||header.size()!=HEADER||rxargon::binding())
        throw std::invalid_argument("Contexto de transporte invalido");
    rxsecure::Array<uint8_t,64> argon{};
    rxargon::derive(recovery.data(),recovery.size(),header.data()+SALT_AT,32,
                   argon.data(),argon.size(),rxargon::MEMORY_KIB,rxargon::PASSES,rxargon::LANES,
                   nullptr,0,nullptr,header.data(),header.size());
    rxsecure::Split extract(64);extract.capture(argon.data(),argon.size());
    const char domain[]="RXC/MLKEM1024+ARGON2ID/v1";
    Bytes transcript(domain,domain+sizeof(domain));
    transcript.insert(transcript.end(),kem.begin(),kem.end());
    transcript.insert(transcript.end(),header.begin(),header.end());
    auto prk_bytes=rxsecure::hmac_blake2b(extract,transcript.data(),transcript.size());
    rxsecure::Split prk(64);prk.capture(prk_bytes.data(),prk_bytes.size());
    auto expanded=rxsecure::hkdf_expand(prk,header.data(),header.size(),64);
    Keys separated;
    separated.enc.copy(0,expanded,0,32);separated.mac.copy(0,expanded,32,32);
    return separated;
}
Hash nonce(const Bytes& header){
    Hash n{};std::copy_n(header.begin()+NONCE_AT,n.size(),n.begin());return n;
}
}
Bytes public_key(const Bytes& seed){
    auto key=private_key(seed);Bytes public_bytes(PUBLIC);size_t n=public_bytes.size();
    require(EVP_PKEY_get_octet_string_param(key.get(),OSSL_PKEY_PARAM_PUB_KEY,public_bytes.data(),public_bytes.size(),&n)==1&&n==PUBLIC);
    return public_bytes;
}
Bytes wrap(const Bytes& master,const Bytes& recovery,const Bytes& public_bytes){
    require(master.size()==MASTER&&recovery.size()==RECOVERY&&public_bytes.size()==PUBLIC);
    crypto::require();rxplatform::DmaWatch watch;watch.check();
    Ctx importer(EVP_PKEY_CTX_new_from_name(nullptr,alg,"provider=default"),EVP_PKEY_CTX_free);
    require(bool(importer)&&EVP_PKEY_fromdata_init(importer.get())==1);
    OSSL_PARAM params[]={
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,const_cast<uint8_t*>(public_bytes.data()),public_bytes.size()),
        OSSL_PARAM_construct_end()};
    EVP_PKEY* raw=nullptr;const int ok=EVP_PKEY_fromdata(importer.get(),&raw,EVP_PKEY_PUBLIC_KEY,params);
    Key key(raw,EVP_PKEY_free);require(ok==1&&bool(key));Ctx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr,key.get(),"provider=default"),EVP_PKEY_CTX_free);
    require(bool(ctx)&&EVP_PKEY_encapsulate_init(ctx.get(),nullptr)==1);
    Bytes header(HEADER);std::copy_n(magic,8,header.begin());rx_secure_random(header.data()+SALT_AT,64);
    Hash kem{};size_t cipherlen=CAPSULE,secretlen=kem.size();
    require(EVP_PKEY_encapsulate(ctx.get(),header.data()+CAP_AT,&cipherlen,kem.data(),&secretlen)==1&&
            cipherlen==CAPSULE&&secretlen==kem.size());
    watch.check();
    auto k=keys(recovery,kem,header);
    auto encrypted=pq_stream(k.enc,nonce(header),master);
    auto tag=pq_tag(k.mac,header,Bytes{},encrypted);
    header.insert(header.end(),encrypted.begin(),encrypted.end());
    header.insert(header.end(),tag.begin(),tag.end());watch.check();return header;
}
bool unwrap(const Bytes& wire,const Bytes& recovery,const Bytes& seed,Bytes& master){
    if(wire.size()!=WIRE||recovery.size()!=RECOVERY||seed.size()!=SEED||std::memcmp(wire.data(),magic,8))return false;
    rxplatform::DmaWatch watch;watch.check();
    auto key=private_key(seed);
    Ctx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr,key.get(),"provider=default"),EVP_PKEY_CTX_free);
    require(bool(ctx)&&EVP_PKEY_decapsulate_init(ctx.get(),nullptr)==1);
    Hash kem{};size_t size=kem.size();
    if(EVP_PKEY_decapsulate(ctx.get(),kem.data(),&size,wire.data()+CAP_AT,CAPSULE)!=1||size!=kem.size())return false;
    Bytes header(wire.begin(),wire.begin()+HEADER);
    auto k=keys(recovery,kem,header);
    Bytes encrypted(wire.begin()+HEADER,wire.begin()+HEADER+MASTER);
    const auto tag=pq_tag(k.mac,header,Bytes{},encrypted);
    if(!equal(tag.data(),wire.data()+HEADER+MASTER,tag.size()))return false;
    auto output=pq_stream(k.enc,nonce(header),encrypted);
    watch.check();master.swap(output);return true;
}
}}
