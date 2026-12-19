#include "aead.hpp"
#include "pq_transport.hpp"
#include "wide_state.hpp"
#include "blake2/blake2.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <stdexcept>
namespace {
unsigned checks=0,transport_calls=0,wide_calls=0;
void check(bool p,const char* msg){if(!p)throw std::runtime_error(msg);++checks;}
template<class F> void rejects(F f,const char* msg){
    bool rejected=false;try{f();}catch(const std::exception&){rejected=true;}check(rejected,msg);
}
}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
namespace rxplatform {
DmaWatch::DmaWatch(){}
DmaWatch::~DmaWatch(){}
void DmaWatch::check(){}
}
extern "C" void __wrap__ZN7rxargon6deriveEPKhmS1_mPhmjjjS1_mPKN8rxsecure5SplitES1_m(
 const uint8_t* key,size_t keylen,const uint8_t* salt,size_t saltlen,uint8_t* out,size_t outlen,
 uint32_t mem,uint32_t passes,uint32_t lanes,const uint8_t*,size_t,const rxsecure::Split*,const uint8_t* ad,size_t adlen){
 check(outlen==64&&mem==rxargon::MEMORY_KIB&&passes==rxargon::PASSES&&lanes==rxargon::LANES,"production KDF params");
 if(adlen){check(saltlen==32&&adlen==cifra::pq::HEADER&&keylen==32,"KEM transcript and salt");++transport_calls;}
 else{check(saltlen==64&&keylen>rxwide::HALF_BYTES,"wide transcript and salt");++wide_calls;}
 cifra::Bytes b(key,key+keylen);b.insert(b.end(),salt,salt+saltlen);if(adlen)b.insert(b.end(),ad,ad+adlen);
 if(blake2b(out,outlen,b.data(),b.size(),nullptr,0))throw std::runtime_error("test KDF");
}
int main(){try{
 using namespace cifra;
 rxsecure::Split key(32);Hash raw{},challenge{};
 Bytes plain(16);for(size_t i=0;i<32;++i){raw[i]=i;challenge[i]=32+i;if(i<16)plain[i]=i;}
 key.set(0,raw.data(),raw.size());
 const uint8_t expected[]={0x93,0xd3,0x55,0xe7,0x1d,0xdf,0xfc,0x59,0x3e,0xc2,0x85,0xcb,0xc3,0x35,0x91,0x9f};
 const uint8_t expected_tag[]={0x28,0x31,0x49,0xe2,0x2f,0x6e,0xe4,0x32,0x34,0x45,0xbb,0x36,0x18,0x8e,0x24,0xa1,0xab,0x1f,0x50,0x8a,0x43,0xa7,0xe0,0x6d,0x68,0xf9,0xbf,0x94,0xcf,0x9c,0x09,0xd9};
 const auto encrypted=pq_stream(key,challenge,plain);
 check(equal(encrypted.data(),expected,16),"independent ChaCha20 vector");
 check(pq_stream(key,challenge,encrypted)==plain,"stream roundtrip");
 const Bytes aad{'h','e','a','d','e','r'};
 const auto mac=pq_tag(key,aad,{},encrypted);
 check(equal(mac.data(),expected_tag,32),"independent HMAC-SHA512/256 vector");
 check([&]{const auto t=pq_tag(key,{},aad,encrypted);return !equal(mac.data(),t.data(),32);}(),"MAC fields cannot be interchanged");
 check(pq_stream(key,challenge,{}).empty(),"empty payload");
 Salt salt{};salt.fill(9);const rxwide::State state{};
 auto wide=[&](const rxwide::State& x,bool inverse){return rxwide::argon_v16(x,salt.data(),salt.size(),aad.data(),aad.size(),inverse,rxargon::MEMORY_KIB,rxargon::PASSES,rxargon::LANES);};
 const auto changed=wide(state,false);check(!equal(changed.data(),state.data(),state.size())&&[&]{const auto r=wide(changed,true);return equal(r.data(),state.data(),state.size());}()&&wide_calls==8,"wide roundtrip at unchanged work profile");
 salt[1279]^=1;check([&]{const auto r=wide(state,false);return !equal(r.data(),changed.data(),changed.size());}(),"complete salt incorporated");
 rejects([&]{rxwide::argon_v16(state,salt.data(),31,aad.data(),aad.size(),false,rxargon::MEMORY_KIB,rxargon::PASSES,rxargon::LANES);},"short salt rejected");
 Envelope e;e.day=20261212;e.group=e.user=e.policy.epoch=1;e.policy.lanes=e.policy.cache_lanes=4;
 e.plain_size=encrypted.size();e.ciphertext=encrypted;e.tag=mac;
 const auto legacy=e.serialize();
 check(legacy.size()==HEADER_SIZE+16+48&&Envelope::parse(legacy).version==15,"legacy wire format retained");
 e.version=16;const auto modern=e.serialize();
 check(modern.size()==HEADER_SIZE+16+32&&Envelope::parse(modern).serialize()==modern,"v16 canonical with full 32-byte tag");
 e.version=17;const auto graph=e.serialize();
 check(Envelope::parse(graph).serialize()==graph&&Envelope::parse(graph).version==17,"v17 graph format canonical");
 e.policy.lanes=e.policy.cache_lanes=3;
 rejects([&]{Envelope::parse(e.serialize());},"v17 rejects fewer than four lanes");
 auto bad=modern;bad[7]='5';rejects([&]{Envelope::parse(bad);},"version relabel rejected");
 bad=modern;bad.pop_back();rejects([&]{Envelope::parse(bad);},"truncated tag rejected");
 const Bytes seed(pq::SEED,0x33),other_seed(pq::SEED,0x34),master(pq::MASTER,0xcc),recovery(pq::RECOVERY,0x56);
 const auto recipient=pq::public_key(seed);
 check(recipient.size()==pq::PUBLIC&&recipient==pq::public_key(seed)&&recipient!=pq::public_key(other_seed),"real ML-KEM recipient keys");
 const auto wire=pq::wrap(master,recovery,recipient);Bytes output{0x61};
 check(wire.size()==pq::WIRE&&transport_calls==1,"canonical hybrid package");
 check(wire!=pq::wrap(master,recovery,recipient),"fresh randomness on every wrap");
 check(pq::unwrap(wire,recovery,seed,output)&&output==master,"real ML-KEM wrap and unwrap");
 const Bytes sentinel{1,2,3};output=sentinel;
 check(!pq::unwrap(wire,recovery,other_seed,output)&&output==sentinel,"wrong recipient, no release");
 auto wrong=recovery;wrong[0]^=1;
 check(!pq::unwrap(wire,wrong,seed,output)&&output==sentinel,"wrong recovery factor, no release");
 for(size_t i:{size_t(0),8ul,40ul,72ul,pq::HEADER,pq::WIRE-1}){
    bad=wire;bad[i]^=1;check(!pq::unwrap(bad,recovery,seed,output)&&output==sentinel,"tampered transport, no release");
 }
 std::printf("PASS %u checks: ChaCha20, HMAC, ML-KEM and wire formats; fixture Argon2id/DMA.\n",checks);
 return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
