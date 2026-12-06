#include "aead.hpp"
#include "crypto_runtime.hpp"
#include <openssl/evp.h>
#include <climits>
#include <memory>
#include <stdexcept>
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
    if(aad.size()>INT_MAX||input.size()>MAX_PLAIN)throw std::invalid_argument("Limite AEAD excedido");
}
}
Bytes aead_seal(const rxsecure::Split& key,const Hash& nonce,const Bytes& aad,const Bytes& input,AeadTag& tag){
    bounds(aad,input);auto ctx=context(key,nonce,true);int n=0,used=0;
    require_ok(EVP_EncryptUpdate(ctx.get(),nullptr,&n,aad.data(),int(aad.size())));
    Bytes output(input.size()+16);
    require_ok(EVP_EncryptUpdate(ctx.get(),output.data(),&used,input.data(),int(input.size())));
    require_ok(EVP_EncryptFinal_ex(ctx.get(),output.data()+used,&n));used+=n;
    if(size_t(used)!=input.size())throw std::runtime_error("Comprimento AEAD invalido");
    require_ok(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_GET_TAG,16,tag.data()));
    output.resize(input.size());return output;
}
bool aead_open(const rxsecure::Split& key,const Hash& nonce,const Bytes& aad,const Bytes& input,const AeadTag& tag,Bytes& output){
    bounds(aad,input);auto ctx=context(key,nonce,false);int n=0,used=0;
    require_ok(EVP_DecryptUpdate(ctx.get(),nullptr,&n,aad.data(),int(aad.size())));
    Bytes temporary(input.size()+16);
    require_ok(EVP_DecryptUpdate(ctx.get(),temporary.data(),&used,input.data(),int(input.size())));
    AeadTag supplied=tag;
    require_ok(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_SET_TAG,16,supplied.data()));
    if(EVP_DecryptFinal_ex(ctx.get(),temporary.data()+used,&n)!=1)return false;
    used+=n;if(size_t(used)!=input.size())return false;
    temporary.resize(input.size());output.swap(temporary);return true;
}
}
