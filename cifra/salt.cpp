#include "direct_syscalls.h"
#include "salt.hpp"
#include "salt_clock.hpp"
#include "hardware_counter.hpp"
#include "blake2/blake2.h"
#include <sys/random.h>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include "crypto_runtime.hpp"
#include <openssl/evp.h>
#include <memory>
namespace cifra {
namespace {
using Context=std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)>;
Context wrapping_context(const rxsecure::Split& pepper,bool encrypt) {
    if(pepper.size()!=32)throw std::invalid_argument("Pepper de salt invalido");
    crypto::require();
    const char domain[]="RXC/SALT-WRAP/KEK/v15";
    auto key=rxsecure::hmac_blake2b(pepper,reinterpret_cast<const uint8_t*>(domain),sizeof(domain)-1);
    Context ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);
    if(!ctx)throw std::runtime_error("Salt wrapping indisponivel");
    EVP_CIPHER_CTX_set_flags(ctx.get(),EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if(EVP_CipherInit_ex(ctx.get(),EVP_aes_256_wrap(),nullptr,key.data(),nullptr,encrypt?1:0)!=1)
        throw std::runtime_error("Salt wrapping falhou");
    // key and OpenSSL schedule use the existing protected/wiping allocators.
    return ctx;
}
}
WrappedSalt wrap_salt(const Salt& salt,const rxsecure::Split& pepper) {
    auto ctx=wrapping_context(pepper,true);Bytes temporary(1304);int n=0,last=0;
    if(EVP_EncryptUpdate(ctx.get(),temporary.data(),&n,salt.data(),salt.size())!=1 ||
       n!=1288 || EVP_EncryptFinal_ex(ctx.get(),temporary.data()+n,&last)!=1 || last!=0)
        throw std::runtime_error("Salt wrapping falhou");
    WrappedSalt result{};std::copy_n(temporary.data(),1288,result.begin());
    return result;
}
Salt unwrap_salt(const WrappedSalt& input,const rxsecure::Split& pepper) {
    auto ctx=wrapping_context(pepper,false);Bytes temporary(1304);int n=0,last=0;
    if(EVP_DecryptUpdate(ctx.get(),temporary.data(),&n,input.data(),input.size())!=1 ||
       n!=1280 || EVP_DecryptFinal_ex(ctx.get(),temporary.data()+n,&last)!=1 || last!=0)
        throw std::runtime_error("Falha de autenticacao do salt");
    Salt result{};std::copy_n(temporary.data(),1280,result.begin());
    return result;
}
Salt hybrid_salt(const Salt& input,uint32_t day,uint32_t group,uint32_t user,
                 uint32_t sequence,bool salt_file) {
    const auto clock_before=detail::sample_salt_clocks();
    rxsecure::Array<uint8_t,32> os{};
    size_t done=0;
    while(done<os.size()) {
        ssize_t n=rx_direct_getrandom(os.data()+done,os.size()-done,GRND_NONBLOCK);
        if(n<0 && errno==EINTR)continue;
        if(n<=0 || size_t(n)>os.size()-done)
            throw std::runtime_error("Salt: CSPRNG local indisponivel ou nao inicializado");
        done+=size_t(n);
    }
    const char* domain=salt_file?"RXC/SALT/file/v1":"RXC/SALT/storage/v1";
    // All variable-purpose values have fixed widths; domain is NUL delimited.
    rxsecure::Bytes material(domain,domain+std::strlen(domain)+1);
    material.insert(material.end(),input.begin(),input.end());
    material.insert(material.end(),os.begin(),os.end());
    for(uint32_t v:{day,group,user,sequence})
        for(unsigned j=0;j<4;++j)material.push_back(uint8_t(v>>(8*j)));
    const auto hardware=tpm::next_hardware_counter();
    const char hardware_domain[]="RXC/TPM-NV/v1";
    material.insert(material.end(),hardware_domain,hardware_domain+sizeof(hardware_domain));
    material.insert(material.end(),hardware.name.begin(),hardware.name.end());
    for(int j=7;j>=0;--j)material.push_back(uint8_t(hardware.value>>(8*j)));
    const auto clock_after=detail::sample_salt_clocks();
    // Two ordered snapshots retain the observed variation during this salt
    // generation. They do not measure VM creation/restore, guarantee entropy,
    // or replace the mandatory OS CSPRNG and provisioned TPM counter above.
    const char clock_domain[]="RXC/SALT/CLOCK-SAMPLES/v1";
    material.insert(material.end(),clock_domain,clock_domain+sizeof(clock_domain));
    material.insert(material.end(),clock_before.begin(),clock_before.end());
    material.insert(material.end(),clock_after.begin(),clock_after.end());
    const size_t counter=material.size();material.resize(counter+4);
    Salt out{};
    for(uint32_t i=0;i<20;++i) {
        for(unsigned j=0;j<4;++j)material[counter+j]=uint8_t(i>>(8*j));
        if(blake2b(out.data()+64*i,64,material.data(),material.size(),nullptr,0))
            throw std::runtime_error("Salt: derivacao BLAKE2b falhou");
    }
    return out;
}
}
