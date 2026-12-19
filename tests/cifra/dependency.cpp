// Exercise the actual private KDF and unchecked CTR recovery. Synthetic inputs
// isolate dependence on Y, T and IV. Only this executable substitutes Argon2id
// with a fast deterministic transcript for structural assertions.

#include "../../cifra/cifra.cpp"
#include <iostream>
#include "blake2/blake2.h"
#include "wav_envelope.hpp"
// Only this test binary substitutes the kernel's page-lock limit.
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
static bool fixed_final=false;
extern "C" void __wrap__ZN7rxargon6deriveEPKhmS1_mPhmjjjS1_mPKN8rxsecure5SplitES1_m(
 const uint8_t* key,size_t n,const uint8_t* salt,size_t sn,uint8_t* out,size_t on,
 uint32_t,uint32_t,uint32_t,const uint8_t*,size_t,const rxsecure::Split*,const uint8_t*,size_t){
    // Isolate the wide state: hold every 64-byte Argon2 fixture result
    // constant so changing Y cannot work merely by changing a short digest.
    if(fixed_final){std::fill_n(out,on,0x52);return;}
    cifra::Bytes in(key,key+n);
    in.insert(in.end(),salt,salt+sn);
    if(blake2b(out,on,in.data(),in.size(),nullptr,0))throw std::runtime_error("fixture KDF");
}
static unsigned checks=0;
static void check(bool ok,const char* name){if(!ok)throw std::runtime_error(name);++checks;std::cout<<"PASS: "<<name<<std::endl;}
static cifra::Bytes inverse(const cifra::Envelope& e,const rxsecure::Split& material){
    cifra::Cipher cipher(material,e.version);return cifra::ctr(cipher,e.iv,e.ciphertext);
}
static void run(uint32_t version){
    cifra::Envelope e;e.version=version;e.policy.epoch=1;e.plain_size=49;e.day=20260923;e.group=1;e.user=7;e.sequence=0;
    for(size_t i=0;i<e.iv.size();++i)e.iv[i]=uint8_t(17+i);
    for(size_t i=0;i<32;++i)e.challenge[i]=uint8_t(64+i);
    for(size_t i=0;i<e.salt.size();++i)e.salt[i]=uint8_t(i);
    cifra::KeyGuard root;for(size_t i=0;i<root.value.size();++i)root.value[i]=uint8_t(3*i+7);
    cifra::KeyGuard y;for(size_t i=0;i<1280;++i)y.value[i]=uint8_t(5*i+1);
    auto block=cifra::work_block(e);
    cifra::KeyGuard target;target.value=cifra::target_commitment(y.value,block,e.salt,e.version);
    auto material=cifra::cipher_keys(root.value,y.value,target.value,block,e.salt,e);
    cifra::Bytes expected(49);for(size_t i=0;i<49;++i)expected[i]=uint8_t(7*i+3);
    cifra::Cipher cipher(material.dek,e.version);e.ciphertext=cifra::ctr(cipher,e.iv,expected);
    e.tag=cifra::pq_tag(material.mac,e.base(),cifra::Bytes(target.value.begin(),target.value.end()),e.ciphertext);
    check(inverse(e,material.dek)==expected,"correct material works with target and tag checks removed (positive control)");
    auto wrong_iv=e;wrong_iv.iv[0]^=1;
    check(inverse(wrong_iv,material.dek)!=expected,"changed IV changes actual CTR plaintext even with correct material and no guards");
    auto wrong=[&](const rxsecure::DerivedKeys& m,const cifra::Target& t,const char* name){
        check(inverse(e,m.dek)!=expected,name);
        auto tag=cifra::pq_tag(m.mac,e.base(),cifra::Bytes(t.begin(),t.end()),e.ciphertext);check(!cifra::equal(tag.data(),e.tag.data(),32),"same bypass fails authentication");
    };
    auto m=cifra::cipher_keys(root.value,target.value,target.value,block,e.salt,e);
    wrong(m,target.value,"stored target cannot replace raw RandomX output in this vector");
    auto changed=target.value;changed[1279]^=1;
    m=cifra::cipher_keys(root.value,y.value,changed,block,e.salt,e);
    wrong(m,changed,"changing target byte 1279 changes actual round keys, even with comparison removed");
    auto altered_y=y.value;altered_y[1279]^=1;
    m=cifra::cipher_keys(root.value,altered_y,target.value,block,e.salt,e);
    wrong(m,target.value,"changing Y byte 1279 changes actual round keys");
    auto altered_root=root.value;altered_root[1279]^=1;
    m=cifra::cipher_keys(altered_root,y.value,target.value,block,e.salt,e);
    wrong(m,target.value,"changing K* byte 1279 changes material");
    auto altered_salt=e.salt;altered_salt[1279]^=1;
    m=cifra::cipher_keys(root.value,y.value,target.value,block,altered_salt,e);
    wrong(m,target.value,"changing salt byte 1279 changes material");
    auto bytes=e.serialize();
    check(std::search(bytes.begin(),bytes.end(),target.value.begin(),target.value.end())==bytes.end(),"target is absent from envelope");
    check(std::search(bytes.begin(),bytes.end(),y.value.begin(),y.value.end())==bytes.end(),"raw RandomX output is absent from envelope");
    check(std::search(bytes.begin(),bytes.end(),root.value.begin(),root.value.end())==bytes.end(),"K* is absent from envelope");
    m.dek.clear();m.mac.clear();
    if(cifra::wide_format(version)){
        // Synthetic mono PCM with 128 opposite-parity pairs per aligned block.
        cifra::Bytes cover(44+512*192);
        const auto ascii=[&](size_t at,const char* str){std::copy_n(str,4,cover.begin()+at);};
        const auto le=[&](size_t at,uint32_t v,size_t n){for(size_t i=0;i<n;++i)cover[at+i]=uint8_t(v>>(8*i));};
        ascii(0,"RIFF");le(4,cover.size()-8,4);ascii(8,"WAVE");ascii(12,"fmt ");
        le(16,16,4);le(20,1,2);le(22,1,2);le(24,44100,4);le(28,88200,4);
        le(32,2,2);le(34,16,2);ascii(36,"data");le(40,cover.size()-44,4);
        for(size_t i=44;i<cover.size();i+=4){
            const uint8_t v=uint8_t((i-44)/2);
            cover[i]=v;cover[i+2]=v+1;
        }
        rxsecure::Split wav_key(1280), pepper(32);
        wav_key.set(0,root.value.data(),root.value.size());
        cifra::wav::require_capacity(cover,bytes.size(),{});
        auto packed=cifra::wav::pack(std::move(cover),bytes,wav_key,target.value,pepper,{});
        check(cifra::wav::unpack(packed,wav_key,target.value,pepper,{})==bytes,
              "native WAV carries an intact wide-format container (fixture Argon2)");
        fixed_final=true;
        auto same_digest=cifra::cipher_keys(root.value,y.value,target.value,block,e.salt,e);
        auto new_state=cifra::cipher_keys(root.value,altered_y,target.value,block,e.salt,e);
        check(inverse(e,same_digest.dek)!=inverse(e,new_state.dek),
              "actual wide partition observes Y even with every Argon2 output fixed");
        fixed_final=false;
        const auto serial=cifra::Envelope::parse(e.serialize());
        const auto reopened=cifra::cipher_keys(root.value,y.value,target.value,cifra::work_block(serial),e.salt,serial);
        check(inverse(serial,reopened.dek)==expected,"wide-format actual cipher_keys + serialized CTR roundtrip (fixture Argon2)");
    }
}
int main(){try{
    run(cifra::GRAPH_FORMAT_VERSION);
    run(cifra::WIDE_FORMAT_VERSION);
    run(cifra::AES_EXPANSION_FORMAT_VERSION);
    std::cout<<"PASS: "<<checks<<" dependency checks (finite vectors; not a security proof)\n";return 0;
}catch(const std::exception& ex){std::cerr<<"FAIL: "<<ex.what()<<'\n';return 1;}}
