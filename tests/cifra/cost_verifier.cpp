// Real AEAD and protected buffers; only KDF workload and platform are fixtures.
#include "cost_verifier.hpp"
#include "argon2id_hash.hpp"
#include "crypto_runtime.hpp"
#include <openssl/evp.h>
#include <cstdio>

namespace {
unsigned n=0,kdf_calls=0;
void check(bool ok,const char* why){++n;if(!ok)throw std::runtime_error(why);}
}
namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){}
DmaWatch::~DmaWatch()noexcept{}
void DmaWatch::check(){}
}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
extern "C" void __wrap__ZN7rxargon6deriveEPKhmS1_mPhmjjjS1_mPKN8rxsecure5SplitES1_m(
    const uint8_t* id,size_t length,const uint8_t* salt,size_t saltsize,uint8_t* out,size_t outsize,
    uint32_t memory,uint32_t passes,uint32_t lanes,const uint8_t*,size_t,const rxsecure::Split* pepper,
    const uint8_t*,size_t){
    check(memory==rxargon::MEMORY_KIB&&passes>=rxargon::PASSES&&passes<=16&&lanes==rxargon::LANES&&
          outsize==64&&pepper&&pepper->size()==32,"full-profile secret inputs");
    ++kdf_calls;
    cifra::crypto::require();
    rxsecure::Bytes b(id,id+length);
    b.insert(b.end(),salt,salt+saltsize);
    rxsecure::Array<uint8_t,32> raw{},zero{};
    pepper->xor_into(raw.data(),zero.data(),0,raw.size());
    b.insert(b.end(),raw.begin(),raw.end());
    unsigned len=0;
    if(EVP_Digest(b.data(),b.size(),out,&len,EVP_sha512(),nullptr)!=1||len!=outsize)
        throw std::runtime_error("test digest failed");
}
int main(){try{
    using namespace cifra;
    const Bytes secret{'a','b','c'},wrong{'w'};
    rxsecure::Split pepper(32);
    const auto base=costs::create(secret,1,4,pepper);
    check(costs::verify(base,secret,1,pepper),"initial verifier valid");
    check(!costs::verify(base,wrong,1,pepper),"wrong credential rejected");
    const auto before=kdf_calls;
    const auto upgraded=costs::upgrade(base,2,5,pepper);
    check(kdf_calls==before+1,"upgrade hashes stored digest only");
    check(costs::verify(upgraded,secret,2,pepper),"onion verification after upgrade");
    check(!costs::verify(base,secret,2,pepper),"local floor rejects old snapshot");
    auto tamper=upgraded;tamper[17]^=1;
    bool bad=false;auto count=kdf_calls;
    try{costs::verify(tamper,secret,2,pepper);}catch(const std::invalid_argument&){bad=true;}
    check(bad&&kdf_calls==count,"tampered cost rejected before KDF");
    bad=false;try{costs::upgrade(upgraded,3,4,pepper);}catch(const std::invalid_argument&){bad=true;}
    check(bad,"downgrade rejected");
    auto third=costs::upgrade(upgraded,3,6,pepper);
    auto fourth=costs::upgrade(third,4,7,pepper);
    check(costs::verify(fourth,secret,4,pepper),"maximum chain still verifies");
    bad=false;try{(void)costs::upgrade(fourth,5,8,pepper);}catch(const std::invalid_argument&){bad=true;}
    check(bad,"layer cap enforced");
    check(costs::recommend(4,200,1000)==5&&costs::recommend(4,1500,1000)==4&&
          costs::recommend(16,200,1000)==16,"budget estimate never downgrades");
    std::printf("PASS %u cost-verifier checks (real authentication, fixture KDF)\n",n);
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
