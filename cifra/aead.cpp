#include "aead.hpp"
#include "crypto_runtime.hpp"
#include <openssl/evp.h>
#include <climits>
#include <memory>
#include <stdexcept>
#include <algorithm>
#include "dma_watch.hpp"
namespace cifra {
namespace {
using Context=std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)>;
void require_ok(int result){if(result!=1)throw std::runtime_error("Falha de autenticacao");}
Context context(const rxsecure::Split& key,const Hash& challenge,bool encrypt){
    if(key.size()!=32)throw std::invalid_argument("Chave AEAD invalida");
    crypto::require();
    Context ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);
    if(!ctx)throw std::runtime_error("AEAD indisponivel");
    require_ok(EVP_CipherInit_ex(ctx.get(),EVP_aes_256_gcm(),nullptr,nullptr,nullptr,encrypt?1:0));
    require_ok(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_SET_IVLEN,12,nullptr));
    // OpenSSL requires a contiguous transient key. Both this temporary and
    // OpenSSL's key schedule use the mandatory protected/wiping allocator.
    rxsecure::Array<uint8_t,32> raw{},zero{};
    key.xor_into(raw.data(),zero.data(),0,32);
    require_ok(EVP_CipherInit_ex(ctx.get(),nullptr,nullptr,raw.data(),challenge.data(),encrypt?1:0));
    wipe(raw.data(),raw.size());
    return ctx;
}
void bounds(const Bytes& aad,const Bytes& input){
    if(aad.size()>INT_MAX||input.size()>MAX_PAYLOAD)throw std::invalid_argument("Limite AEAD excedido");
}
// Fixed-size chunks bound the work between cooperative DMA checks without
// changing GCM's byte stream, nonce, tag or authenticated-data ordering.
constexpr size_t chunk_bytes=64*1024;
void update_aad(EVP_CIPHER_CTX* ctx,const Bytes& aad,rxplatform::DmaWatch& monitor){
    for(size_t offset=0;offset<aad.size();){
        monitor.check();
        int n=0;
        const size_t chunk=std::min(chunk_bytes,aad.size()-offset);
        require_ok(EVP_CipherUpdate(ctx,nullptr,&n,aad.data()+offset,int(chunk)));
        offset+=chunk;
    }
}
size_t update_payload(EVP_CIPHER_CTX* ctx,const Bytes& input,Bytes& output,
                      rxplatform::DmaWatch& monitor){
    size_t used=0;
    for(size_t offset=0;offset<input.size();){
        monitor.check();
        int n=0;
        const size_t chunk=std::min(chunk_bytes,input.size()-offset);
        require_ok(EVP_CipherUpdate(ctx,output.data()+used,&n,input.data()+offset,int(chunk)));
        if(n<0 || size_t(n)>output.size()-used)throw std::runtime_error("Comprimento AEAD invalido");
        used+=size_t(n);offset+=chunk;
    }
    return used;
}
}
Bytes aead_seal(const rxsecure::Split& key,const Hash& nonce,const Bytes& aad,const Bytes& input,AeadTag& tag){
    bounds(aad,input);rxplatform::DmaWatch monitor;monitor.check();
    auto ctx=context(key,nonce,true);int n=0;
    update_aad(ctx.get(),aad,monitor);
    Bytes output(input.size()+16);
    size_t used=update_payload(ctx.get(),input,output,monitor);monitor.check();
    require_ok(EVP_EncryptFinal_ex(ctx.get(),output.data()+used,&n));used+=n;
    if(size_t(used)!=input.size())throw std::runtime_error("Comprimento AEAD invalido");
    AeadTag pending_tag{};
    require_ok(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_GET_TAG,16,pending_tag.data()));
    output.resize(input.size());monitor.check();tag=pending_tag;return output;
}
bool aead_open(const rxsecure::Split& key,const Hash& nonce,const Bytes& aad,const Bytes& input,const AeadTag& tag,Bytes& output){
    bounds(aad,input);rxplatform::DmaWatch monitor;monitor.check();
    auto ctx=context(key,nonce,false);int n=0;
    update_aad(ctx.get(),aad,monitor);
    Bytes temporary(input.size()+16);
    size_t used=update_payload(ctx.get(),input,temporary,monitor);monitor.check();
    AeadTag supplied=tag;
    require_ok(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_SET_TAG,16,supplied.data()));
    if(EVP_DecryptFinal_ex(ctx.get(),temporary.data()+used,&n)!=1)return false;
    used+=n;if(size_t(used)!=input.size())return false;
    temporary.resize(input.size());monitor.check();output.swap(temporary);return true;
}
}
