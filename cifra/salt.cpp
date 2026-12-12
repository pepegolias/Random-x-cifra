#include "direct_syscalls.h"
#include "cpu_entropy.hpp"
#include "salt.hpp"
#include "salt_health.hpp"
#include "salt_clock.hpp"
#include "instance_entropy.hpp"
#include "signed_seed.hpp"
#include "hardware_counter.hpp"
#include "blake2/blake2.h"
#include <array>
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
    return hybrid_salt(input,day,group,user,sequence,salt_file,{});
}
Salt hybrid_salt(const Salt& input,uint32_t day,uint32_t group,uint32_t user,
                 uint32_t sequence,bool salt_file,const timeguard::Check& check,const rxsecure::Split* pepper) {
    // POSIX fork children must exec; use the existing memory security gate
    // before any salt side effect. VM generation and entropy are never cached.
    rxsecure::require();
    using GenerationId=std::array<uint8_t,RX_SALT_VM_ID_BYTES>;
    GenerationId generation{};
    const int kind=rx_salt_generation_id(generation.data());
    if(kind!=0 && kind!=1)
        throw std::runtime_error("Salt: geracao da VM nao verificada");
    const auto check_generation=[&] {
        GenerationId observed{};
        if(rx_salt_generation_id(observed.data())!=kind || observed!=generation)
            throw std::runtime_error("Salt: geracao mudou ou deixou de ser verificavel");
    };

    const auto clock_before=detail::sample_salt_clocks();
    rxsecure::Array<uint8_t,64> os{};
    size_t done=0;
    while(done<os.size()) {
        ssize_t n=rx_salt_read_entropy(os.data()+done,os.size()-done);
        if(n<0 && errno==EINTR)continue;
        if(n<=0 || size_t(n)>os.size()-done)
            throw std::runtime_error("Salt: CSPRNG local indisponivel ou nao inicializado");
        done+=size_t(n);
    }
    rxsecure::Array<uint8_t,32> cpu_seed{};
    uint64_t tsc[2]={};
    if(!rx_salt_cpu_sample(cpu_seed.data(),tsc)||tsc[1]<=tsc[0])
        throw std::runtime_error("Salt: entropia de CPU ou progresso TSC nao verificado");
    rx_salt_validate_sources(os.data(),cpu_seed.data());
    check_generation(); // Reject a restore during entropy collection before TPM use.
    signed_seed::Seed extra{};
    const bool have_signed_seed=kind==1;
    if(have_signed_seed){
        const char label[]="RXC/SALT/VM-CHALLENGE/v1";
        rxsecure::Bytes proof(label,label+sizeof(label));
        proof.insert(proof.end(),generation.begin(),generation.end());
        proof.insert(proof.end(),os.begin(),os.end());
        proof.insert(proof.end(),cpu_seed.begin(),cpu_seed.end());
        for(uint64_t v:tsc)for(unsigned i=0;i<8;++i)proof.push_back(uint8_t(v>>(8*i)));
        signed_seed::Challenge challenge{};
        if(blake2b(challenge.data(),challenge.size(),proof.data(),proof.size(),nullptr,0)||
           !rx_salt_signed_seed(generation,challenge,extra))
            throw std::runtime_error("Salt: fonte assinada obrigatoria para VM");
        check_generation();
    }
    const char* domain=salt_file?"RXC/SALT/file/v3":"RXC/SALT/storage/v3";
    // The VM identifier is diversification, not secret or credited entropy.
    rxsecure::Bytes material(domain,domain+std::strlen(domain)+1);
    material.push_back(uint8_t(kind));
    material.insert(material.end(),generation.begin(),generation.end());
    material.insert(material.end(),input.begin(),input.end());
    material.insert(material.end(),os.begin(),os.end());
    const char cpu_domain[]="RXC/SALT/CPU-SAMPLE/v1";
    material.insert(material.end(),cpu_domain,cpu_domain+sizeof(cpu_domain));
    material.insert(material.end(),cpu_seed.begin(),cpu_seed.end());
    for(uint64_t v:tsc)for(unsigned i=0;i<8;++i)material.push_back(uint8_t(v>>(8*i)));
    if(have_signed_seed) {
        const char seed_domain[]="RXC/SALT/HOST-ED25519/v1";
        material.insert(material.end(),seed_domain,seed_domain+sizeof(seed_domain));
        material.insert(material.end(),extra.begin(),extra.end());
    }
    for(uint32_t v:{day,group,user,sequence})
        for(unsigned j=0;j<4;++j)material.push_back(uint8_t(v>>(8*j)));
    // Standalone legacy salt-transcript callers keep their encoding; all
    // credential and archive entry points supply the protected device pepper.
    timeguard::Epoch epoch{};
    if(pepper)epoch=timeguard::admit(salt_file?"saltgen":"archive-seal",[&]{
        check_generation();
        if(check)check();
    },pepper);
    else epoch.counter=tpm::next_hardware_counter();
    const auto& hardware=epoch.counter;
    const char hardware_domain[]="RXC/TPM-NV/v1";
    material.insert(material.end(),hardware_domain,hardware_domain+sizeof(hardware_domain));
    material.insert(material.end(),hardware.name.begin(),hardware.name.end());
    for(int j=7;j>=0;--j)material.push_back(uint8_t(hardware.value>>(8*j)));
    if(pepper){
        const char delay_domain[]="RXC/SALT/TIME-GUARD/v1";
        material.insert(material.end(),delay_domain,delay_domain+sizeof(delay_domain));
        material.insert(material.end(),epoch.delay.begin(),epoch.delay.end());
    }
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
    rx_salt_condition_and_check(out.data());
    check_generation(); // Do not return a salt observed across generations.
    return out;
}
}
