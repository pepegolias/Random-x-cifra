#include "execution_integrity.hpp"
#include <cstddef>

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <memory>
#include <openssl/evp.h>
#include "crypto_runtime.hpp"

extern "C" {
int rx_blake2b_public_text(uint8_t out[64],const uint8_t* text,size_t n);
extern const uint8_t __rxc_text_start[],__rxc_text_end[],rx_expected_text_hash[160];
}
namespace cifra { namespace integrity {
namespace {
bool untraced() noexcept {
    FILE* status=std::fopen("/proc/self/status","re");
    if(!status)return false;
    bool valid=false;
    char line[256];
    while(std::fgets(line,sizeof(line),status)){
        if(std::strncmp(line,"TracerPid:",10))continue;
        const char* p=line+10;
        while(*p==' '||*p=='\t')++p;
        valid=(p[0]=='0'&&(p[1]=='\n'||p[1]=='\0'));
        break;
    }
    return std::fclose(status)==0&&valid;
}
}
bool verify_before_secret() noexcept {
    const auto begin=reinterpret_cast<uintptr_t>(__rxc_text_start);
    const auto end=reinterpret_cast<uintptr_t>(__rxc_text_end);
    if(end<=begin||end-begin>64*1024*1024||!untraced())return false;
    uint8_t measured[64];
    if(rx_blake2b_public_text(measured,__rxc_text_start,end-begin))return false;
    // The .rxc_integrity section is patched after linking and is not .text.
    uint8_t difference=0;
    for(size_t i=0;i<sizeof(measured);++i)difference|=measured[i]^rx_expected_text_hash[i];
    if(difference)return false;
    const uint8_t* public_key=rx_expected_text_hash+64;
    const uint8_t* signature=public_key+32;
    uint8_t has_key=0;
    for(size_t i=0;i<32;++i)has_key|=public_key[i];
    if(!has_key){
#if defined(RXC_REQUIRE_BUILD_SIGNATURE)
        return false;
#else
        uint8_t has_signature=0;
        for(size_t i=0;i<64;++i)has_signature|=signature[i];
        return has_signature==0;
#endif
    }
    try {
        crypto::require();
        using Key=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
        using Context=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
        Key key(EVP_PKEY_new_raw_public_key_ex(nullptr,"ED25519","provider=default",public_key,32),EVP_PKEY_free);
        Context ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        return key&&ctx&&EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,key.get())==1&&
               EVP_DigestVerify(ctx.get(),signature,64,measured,sizeof(measured))==1;
    }catch(...){return false;}
}
}}
