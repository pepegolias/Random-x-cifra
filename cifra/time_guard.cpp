#include "time_guard.hpp"
#include "direct_syscalls.h"
#include <openssl/bn.h>
#include <openssl/sha.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <vector>

namespace cifra { namespace timeguard {
namespace {
// RSA-2048 challenge modulus. We assume the factorization is unknown.
// The result enforces sequential work, not a duration in SI seconds.
const char modulus[]=
"2519590847565789349402718324004839857142928212620403202777713783604366202070"
"7595556264018525880784406918290641249515082189298559149176184502808489120072"
"8449926873928072877767359714183472702618963750149718246911650776133798590957"
"0009733045974880842840179742910064245869181719511874612151517265463228221686"
"9987549182422433637259085141865462043576798423387184774447920739934236584823"
"8242811981638150106748104516603773060562016196762561338441436038339044149526"
"3443219011465754445417842402092461651572335077870774981712577246796292638635"
"6373289912154831438167899885040445364023527381951378636564391212010397122822"
"120720357";
using Num=std::unique_ptr<BIGNUM,decltype(&BN_clear_free)>;
using Ctx=std::unique_ptr<BN_CTX,decltype(&BN_CTX_free)>;
using Mont=std::unique_ptr<BN_MONT_CTX,decltype(&BN_MONT_CTX_free)>;
void require(bool ok){if(!ok)throw std::runtime_error("Barreira temporal: calculo ou CSPRNG indisponivel");}
Num challenge_prime(const Nonce& seed,const Delay& y,unsigned steps,BN_CTX* ctx){
    const char domain[]="RXC/TIME-GUARD/WESOLOWSKI/1";
    std::vector<uint8_t> material(domain,domain+sizeof(domain));
    material.insert(material.end(),seed.begin(),seed.end());
    material.insert(material.end(),y.begin(),y.end());
    for(unsigned i=0;i<4;++i)material.push_back(uint8_t(steps>>(8*i)));
    const size_t at=material.size();material.resize(at+4);
    Num candidate(BN_new(),BN_clear_free);require(bool(candidate));
    for(uint32_t trial=0;trial<4096;++trial){
        for(unsigned i=0;i<4;++i)material[at+i]=uint8_t(trial>>(8*i));
        std::array<uint8_t,32> digest{};
        require(SHA256(material.data(),material.size(),digest.data())!=nullptr);
        // 128-bit prime challenge, freshly hashed for each candidate.
        digest[0]|=0x80;digest[15]|=1;
        require(BN_bin2bn(digest.data(),16,candidate.get())!=nullptr);
        const int prime=BN_check_prime(candidate.get(),ctx,nullptr);
        require(prime>=0);
        if(prime==1)return candidate;
    }
    throw std::runtime_error("Barreira temporal: desafio primo indisponivel");
}

}
Nonce fresh_nonce(){
    Nonce nonce{};size_t off=0;
    while(off<nonce.size()){
        const auto n=rx_direct_getrandom(nonce.data()+off,nonce.size()-off,0);
        if(n<0&&errno==EINTR)continue;
        require(n>0&&size_t(n)<=nonce.size()-off);off+=size_t(n);
    }
    return nonce;
}
Delay evaluate(const Nonce& nonce,unsigned steps,const Check& check){
    require(steps&&steps<=Work);
    BIGNUM* raw=nullptr;
    const int len=BN_dec2bn(&raw,modulus);
    Num n(raw,BN_clear_free), x(BN_bin2bn(nonce.data(),nonce.size(),nullptr),BN_clear_free),
        gcd(BN_new(),BN_clear_free),v(BN_new(),BN_clear_free),g(BN_new(),BN_clear_free);
    Ctx ctx(BN_CTX_new(),BN_CTX_free);Mont mont(BN_MONT_CTX_new(),BN_MONT_CTX_free);
    require(len==sizeof(modulus)-1&&n&&BN_num_bits(n.get())==2048&&x&&gcd&&v&&g&&ctx&&mont&&
        !BN_is_zero(x.get())&&!BN_is_one(x.get())&&BN_gcd(gcd.get(),x.get(),n.get(),ctx.get())&&BN_is_one(gcd.get())&&
        BN_mod_sqr(g.get(),x.get(),n.get(),ctx.get())&&!BN_is_one(g.get())&&
        BN_MONT_CTX_set(mont.get(),n.get(),ctx.get())&&BN_to_montgomery(v.get(),g.get(),mont.get(),ctx.get()));
    for(unsigned i=0;i<steps;++i){
        if(check&&i%4096==0)check();
        require(BN_mod_mul_montgomery(v.get(),v.get(),v.get(),mont.get(),ctx.get()));
    }
    Delay out{};
    require(BN_from_montgomery(x.get(),v.get(),mont.get(),ctx.get())&&
        BN_bn2binpad(x.get(),out.data(),out.size())==int(out.size()));
    // Generate pi = g^floor(2^steps/l) by streaming the quotient bits, then
    // independently recompute the remainder for the verification equation.
    const auto ell=challenge_prime(nonce,out,steps,ctx.get());
    Num base(BN_new(),BN_clear_free),pi(BN_new(),BN_clear_free),
        rem(BN_new(),BN_clear_free),power(BN_new(),BN_clear_free),
        two(BN_new(),BN_clear_free),left(BN_new(),BN_clear_free),right(BN_new(),BN_clear_free);
    require(g&&base&&pi&&rem&&power&&two&&left&&right&&BN_one(rem.get())&&BN_one(pi.get())&&
        BN_to_montgomery(pi.get(),pi.get(),mont.get(),ctx.get())&&
        BN_to_montgomery(base.get(),g.get(),mont.get(),ctx.get()));
    for(unsigned i=0;i<steps;++i){
        if(check&&i%4096==0)check();
        require(BN_lshift1(rem.get(),rem.get())&&
                BN_mod_mul_montgomery(pi.get(),pi.get(),pi.get(),mont.get(),ctx.get()));
        if(BN_cmp(rem.get(),ell.get())>=0)
            require(BN_sub(rem.get(),rem.get(),ell.get())&&
                    BN_mod_mul_montgomery(pi.get(),pi.get(),base.get(),mont.get(),ctx.get()));
    }
    require(BN_from_montgomery(pi.get(),pi.get(),mont.get(),ctx.get())&&
            BN_set_word(two.get(),2)&&BN_set_word(power.get(),steps)&&
            BN_mod_exp(rem.get(),two.get(),power.get(),ell.get(),ctx.get())&&
            BN_mod_exp(left.get(),pi.get(),ell.get(),n.get(),ctx.get())&&
            BN_mod_exp(right.get(),g.get(),rem.get(),n.get(),ctx.get())&&
            BN_mod_mul(left.get(),left.get(),right.get(),n.get(),ctx.get())&&
            BN_cmp(left.get(),x.get())==0);
    if(check)check();
    return out;
}
Epoch admit(const char* domain,const Check& check,const rxsecure::Split* pepper){
    if(check)check();
    // The existing TPM transaction compares the ledger with hardware,
    // advances exactly once, and fsyncs before returning. Never retry it.
    Epoch epoch{pepper?tpm::next_protected_counter(*pepper):tpm::next_hardware_counter(),{}};
    const auto random=fresh_nonce();
    const char label[]="RXC/TIME-GUARD/1";
    std::vector<uint8_t> material(label,label+sizeof(label));
    material.insert(material.end(),domain,domain+std::strlen(domain)+1);
    material.insert(material.end(),epoch.counter.name.begin(),epoch.counter.name.end());
    for(unsigned i=0;i<8;++i)material.push_back(uint8_t(epoch.counter.value>>(8*i)));
    material.insert(material.end(),random.begin(),random.end());
    Nonce seed{};require(SHA256(material.data(),material.size(),seed.data())!=nullptr);
    epoch.delay=evaluate(seed,Work,check);
    return epoch;
}
}}
