// Real AEAD and protected buffers; only KDF workload and platform are fixtures.
#include "opaque_volume.hpp"
#include "argon2id_hash.hpp"
#include "crypto_runtime.hpp"
#include <openssl/evp.h>
#include <cstdio>

namespace {
unsigned n=0;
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
    check(memory==rxargon::MEMORY_KIB&&passes==rxargon::PASSES&&lanes==rxargon::LANES&&
          outsize==64&&pepper&&pepper->size()==32,"full-profile secret inputs");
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
    const Bytes ca{'a'},cb{'b'},wrong{'w'},a{'x','x','x'},b{'y'};
    rxsecure::Split pepper(32),other(32);
    rxsecure::Array<uint8_t,32> seed{};seed[0]=1;other.set(0,seed.data(),32);
    const auto v=opaque::pack(a,ca,b,cb,256,pepper);
    check(v.size()==32+8*(256+24),"fixed-size geometry");
    const auto second=opaque::pack(a,ca,b,cb,256,pepper);
    check(!equal(v.data(),second.data(),v.size()),"fresh randomness across two packs");
    Bytes got;
    check(opaque::unpack(v,ca,pepper,got)&&got==a,"first credential recovers first payload");
    check(opaque::unpack(v,cb,pepper,got)&&got==b,"second credential recovers second payload");
    check(!opaque::unpack(v,wrong,pepper,got)&&got==b,"invalid credential leaves output alone");
    check(!opaque::unpack(v,ca,other,got)&&got==b,"wrong pepper leaves output alone");
    auto modified=v;modified[0]^=1;
    check(!opaque::unpack(modified,cb,pepper,got),"salt substitution rejected");
    modified=v;
    for(size_t i=32;i<modified.size();i+=256+24)modified[i]^=1;
    check(!opaque::unpack(modified,ca,pepper,got),"tampered records rejected");
    modified=v;modified.pop_back();
    check(!opaque::unpack(modified,ca,pepper,got),"truncated geometry refused");
    bool duplicate=false;try{opaque::pack(a,ca,b,ca,256,pepper);}catch(const std::invalid_argument&){duplicate=true;}
    check(duplicate,"duplicate credentials rejected");
    const auto empty=opaque::pack({},ca,b,cb,256,pepper);
    check(opaque::unpack(empty,ca,pepper,got)&&got.empty(),"zero-length payload valid");
    std::printf("PASS %u opaque-wrapper checks (real AEAD, fixture KDF)\n",n);
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
