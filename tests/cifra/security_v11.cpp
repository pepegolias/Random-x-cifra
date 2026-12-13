// Synthetic secrets only. Kernel calls and page locks are wrapped in this
// separately linked test executable; production never includes these stubs.
#include "cifra.hpp"
#include "aead.hpp"
#include "salt.hpp"
#include "hardware_counter.hpp"
#include "wav_envelope.hpp"
#include <sys/random.h>
#include <time.h>
#include "security.hpp"
#include "argon2id_hash.hpp"
#include "cpu_hardening.hpp"
#include "wide_state.hpp"
#include "memory_pool.hpp"
#include "blake2/blake2.h"
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <map>
#include <thread>
#include <chrono>
#include <linux/keyctl.h>
#include <sched.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
extern "C" void rxa2_initial_hash(uint8_t*,argon2_context*,argon2_type);
extern "C" void* __real_rx_secure_alloc(size_t);
#ifdef __GLIBC__
using FixtureRlimitResource = __rlimit_resource_t;
#else
using FixtureRlimitResource = int;
#endif
extern "C" int __real_getrlimit(FixtureRlimitResource,struct rlimit*);
namespace {
unsigned checks=0;
int salt_rng_mode=0;unsigned salt_rng_calls=0;
bool deny_keyring=false,allow_pool=false,wav_fixture_topology=false;
std::atomic<unsigned> matrix_allocations{0};
struct FakeKey {std::string name;std::vector<uint8_t> bytes;unsigned perms=0x003f0000;};
std::map<long,FakeKey> keys;
long next_key=100;
void check(bool ok,const char* label){if(!ok)throw std::runtime_error(label);++checks;std::cout<<"PASS "<<label<<'\n';}
template<class F> void rejects(F f,const char* label){bool bad=false;try{f();}catch(const std::exception&){bad=true;}check(bad,label);}
bool same(const uint8_t* a,const uint8_t* b,size_t n){return cifra::equal(a,b,n);}
cifra::Envelope envelope(){cifra::Envelope e;e.day=20261008;e.group=1;e.user=7;e.policy.epoch=1;return e;}
void ct(){
    std::array<uint8_t,1280> a{},b{};check(same(a.data(),b.data(),a.size()),"CT equal");
    bool all=true;for(size_t i=0;i<a.size();++i){b[i]=1;all&=!same(a.data(),b.data(),a.size());b[i]=0;}
    check(all,"CT every mismatch position including final target byte");check(same(nullptr,nullptr,0),"CT zero length");
    rxsecure::Array<uint8_t,32> key;key.fill(0x0b);rxsecure::Split split(32);split.set(0,key.data(),32);
    const uint8_t message[]={'a','b','c'};auto result=rxsecure::hmac_blake2b(split,message,3);
    uint8_t ipad[128],opad[128],inner[64],expected[64];
    for(size_t i=0;i<128;++i){ipad[i]=uint8_t((i<32?key[i]:0)^0x36);opad[i]=uint8_t((i<32?key[i]:0)^0x5c);}
    blake2b_state st{};blake2b_init(&st,64);blake2b_update(&st,ipad,128);blake2b_update(&st,message,3);blake2b_final(&st,inner,64);
    blake2b_init(&st,64);blake2b_update(&st,opad,128);blake2b_update(&st,inner,64);blake2b_final(&st,expected,64);
    check(same(result.data(),expected,64),"split HMAC agrees with independent RFC2104 composition");
}
void native(){
    auto e=envelope();auto header=e.base();
    rxsecure::Array<uint8_t,32> p;p.fill(3);rxsecure::Split pepper(32);pepper.set(0,p.data(),32);
    uint8_t password[32],salt[16],q[8],secret[44],expected[64],actual[64],before[64];
    std::memset(password,1,32);std::memset(salt,2,16);std::memset(q,5,8);
    std::copy(p.begin(),p.end(),secret);secret[32]=8;secret[33]=secret[34]=secret[35]=0;std::copy(q,q+8,secret+36);
    argon2_context ctx{};ctx.pwd=password;ctx.pwdlen=32;ctx.salt=salt;ctx.saltlen=16;ctx.outlen=32;
    ctx.m_cost=1048576;ctx.t_cost=4;ctx.lanes=4;ctx.version=0x13;ctx.secret=q;ctx.secretlen=8;
    uint8_t prehashed[64];blake2b(prehashed,64,password,32,nullptr,0);
    auto reference=ctx;reference.pwd=prehashed;reference.pwdlen=64;reference.secret=secret;reference.secretlen=44;reference.ad=header.data();reference.adlen=header.size();
    rxa2_initial_hash(expected,&reference,Argon2_id);
    {
        rxargon::BoundContext binding(pepper,header.data(),header.size());
        rxargon::initial_digest(actual,ctx,Argon2_id);std::copy(actual,actual+64,before);
        check(same(expected,actual,64),"native Argon2 K/X equals reference H0 with pepper and full header");
        rxsecure::Split split_q(8);split_q.set(0,q,8);auto split_ctx=ctx;split_ctx.secret=nullptr;split_ctx.secretlen=0;
        rxargon::initial_digest(actual,split_ctx,Argon2_id,&split_q);
        check(same(expected,actual,64),"MAC XOR shares feed same native secret field");
        rejects([&](){uint8_t out[32];rxargon::derive(password,32,salt,16,out,32,65536,3,4);},"bound KDF refuses lower than exact profile before allocation");
    }
    header[1368]^=1;
    {rxargon::BoundContext binding(pepper,header.data(),header.size());rxargon::initial_digest(actual,ctx,Argon2_id);}
    check(!same(before,actual,64),"changing header changes H0 through native X");header[1368]^=1;
    p[31]^=1;pepper.set(0,p.data(),32);
    {rxargon::BoundContext binding(pepper,header.data(),header.size());rxargon::initial_digest(actual,ctx,Argon2_id);}
    check(!same(before,actual,64),"changing pepper changes H0 through native K");
    ctx.m_cost=32;ctx.secret=q;ctx.secretlen=8;ctx.ad=salt;ctx.adlen=12;
    rxargon::initial_digest(actual,ctx,Argon2_id);auto unbound_ref=ctx;unbound_ref.pwd=prehashed;unbound_ref.pwdlen=64;rxa2_initial_hash(expected,&unbound_ref,Argon2_id);
    check(same(expected,actual,64),"unbound prehashed H0 equals reference composition (no memory-hard KDF)");
    for(auto params: {std::array<unsigned,3>{65535,3,1},std::array<unsigned,3>{65536,2,1},std::array<unsigned,3>{65536,3,0}})
        rejects([&](){uint8_t out[32];rxargon::derive(password,32,salt,16,out,32,params[0],params[1],params[2]);},"hard floor rejects before matrix allocation");
    check(matrix_allocations==0,"native tests performed no matrix allocations");
}
void gate(){
    auto authority=cifra::authority_generate();auto policy=cifra::sign_policy(1,authority.secret,4);
    check(cifra::policy_signature(policy,authority.pub.data()),"Ed25519 signed policy");
    auto altered=policy;altered.signature[63]^=1;
    check(!cifra::policy_signature(altered,authority.pub.data()),"Ed25519 altered signature rejected");
    rxsecure::Array<uint8_t,32> pepper;pepper.fill(0xa5);cifra::provision(authority.pub,policy,pepper);
    rejects([&](){cifra::provision(authority.pub,policy,pepper);},"provision never overwrites existing pepper");
    cifra::Access access;auto e=envelope();cifra::prepare_gate(e,access);cifra::verify_gate(e,access);
    check(cifra::verify_pow(e),"PoW and keyed preflight succeed");
    auto bytes=e.serialize();check(bytes.size()==cifra::HEADER_SIZE+48,"canonical empty envelope length");
    auto parsed=cifra::Envelope::parse(bytes);check(parsed.serialize()==bytes,"canonical serialization roundtrip");
    auto other=e;other.policy.lanes=other.policy.cache_lanes=2;
    auto other_wire=other.serialize();auto other_parsed=cifra::Envelope::parse(other_wire);
    check(other_parsed.policy.lanes==2&&other_parsed.policy.cache_lanes==2,"recorded topology survives parser without local CPU substitution");
    rejects([&](){cifra::verify_gate(other_parsed,access);},"changing a valid lane count invalidates the signed policy/gate");
    auto invalid=policy;invalid.lanes=invalid.cache_lanes=0;
    rejects([&](){invalid.body();},"zero topology lanes rejected");
    invalid.lanes=invalid.cache_lanes=65;
    rejects([&](){invalid.body();},"out-of-range topology rejected without truncation");
    auto signed_two=cifra::sign_policy(1,authority.secret,2);
    check(cifra::policy_signature(signed_two,authority.pub.data()),"explicit target profile can be signed off-host");
    for(size_t offset:{size_t(0),size_t(8),size_t(12),size_t(16),size_t(20),size_t(2392+20),size_t(2392+24),size_t(2392+28),size_t(2392+32),size_t(2392+36),size_t(2392+40),size_t(2392+44),size_t(2392+48),size_t(2392+52),size_t(2392+56),size_t(2392+60)}){
        auto changed=bytes;changed[offset]^=1;rejects([&](){cifra::Envelope::parse(changed);},"schema/algorithm/hyperparameter change rejected by parser");
    }
    auto truncated=bytes;truncated.pop_back();rejects([&](){cifra::Envelope::parse(truncated);},"truncation rejected");
    auto legacy=bytes;legacy[7]='1';rejects([&](){cifra::Envelope::parse(legacy);},"legacy schema rejected");
    for(size_t offset:{size_t(32),size_t(1320),size_t(1368),size_t(2520),size_t(2528)}){
        auto changed=bytes;changed[offset]^=1;auto bad=cifra::Envelope::parse(changed);
        cifra::SecretKey key(1280);cifra::Target target;cifra::Bytes output{7,8,9};
        rejects([&](){cifra::unlock(bad,key,target,output,access,true);},"modified header rejected before Argon2/RandomX");
        check(output==cifra::Bytes({7,8,9}),"plaintext output untouched on preflight failure");
    }
    auto bad_mac=e;bad_mac.gate[31]^=1;
    rejects([&](){cifra::verify_gate(bad_mac,access);},"valid PoW with wrong header MAC rejected");
    auto next=cifra::sign_policy(2,authority.secret,4);cifra::advance_policy(next);
    rejects([&](){access.validate(policy);},"cached Access rechecks monotonic epoch floor");
    rejects([&](){cifra::advance_policy(policy);},"epoch cannot move backwards through API");
    rejects([&](){cifra::advance_policy(next);},"epoch cannot remain equal through API");
    deny_keyring=true;rejects([&](){cifra::Access forbidden;},"keyring denial has no fallback");deny_keyring=false;
    check(matrix_allocations==0,"all preflight rejections made zero matrix allocations");
}
void padding_wire(){
    auto old=envelope();
    auto old_wire=old.serialize();
    auto prior=cifra::Envelope::parse(old_wire);
    check(!prior.padded&&prior.serialize()==old_wire,"plain RXCIFR15 length unchanged");
    auto fresh=old;
    fresh.padded=true;fresh.plain_size=1024;
    fresh.ciphertext.assign(1024,0x5a);
    const auto wire=fresh.serialize();
    auto parsed=cifra::Envelope::parse(wire);
    check(parsed.padded&&parsed.plain_size==1024&&parsed.serialize()==wire,"canonical padded RXCIFR15 length roundtrip");
    check(wire.size()==3632,"padded RXCIFR15 length includes only header, payload and tags");
    auto short_one=fresh;short_one.plain_size=33;short_one.ciphertext.resize(33);
    rejects([&](){cifra::Envelope::parse(short_one.serialize());},"nonaligned padded length refused");
}
void topology_profile(){
    auto e=envelope();e.policy.lanes=e.policy.cache_lanes=2;auto header=e.base();
    rxsecure::Array<uint8_t,32> raw;raw.fill(3);rxsecure::Split pepper(32);pepper.set(0,raw.data(),32);
    uint8_t pwd[16]={1},salt[16]={2},pre[64],actual[64],expected[64],secret[36]={};
    std::copy(raw.begin(),raw.end(),secret);blake2b(pre,64,pwd,16,nullptr,0);
    argon2_context ctx{};ctx.lanes=2;ctx.outlen=32;ctx.m_cost=1048576;ctx.t_cost=4;ctx.version=0x13;
    ctx.pwd=pwd;ctx.pwdlen=16;ctx.salt=salt;ctx.saltlen=16;
    auto ref=ctx;ref.pwd=pre;ref.pwdlen=64;ref.secret=secret;ref.secretlen=36;ref.ad=header.data();ref.adlen=header.size();
    rxa2_initial_hash(expected,&ref,Argon2_id);
    {
        rxargon::BoundContext binding(pepper,header.data(),header.size(),2,2);
        check(rxargon::effective_lanes()==2,"bound KDF selects the authenticated profile");
        rxargon::initial_digest(actual,ctx,Argon2_id);
        check(same(actual,expected,64),"two-lane prehashed H0 agrees with independent RFC composition");
        rejects([&](){uint8_t out[32];rxargon::derive(pwd,16,salt,16,out,32,1048576,4,4);},"bound KDF rejects overriding the recorded lane count before allocation");
    }
    check(rxargon::effective_lanes()==4,"unbound public IV profile remains deterministic");
    rejects([&](){rxargon::BoundContext bad(pepper,header.data(),header.size(),2,3);},"mismatched main/cache profiles rejected");
}
void budget(){
    uint64_t g=1024ULL*1024*1024;
    check(rxargon::within_budget(8*g,4*g,8*g,g,2*g),"normal memory budget accepted");
    check(!rxargon::within_budget(8*g,4*g,8*g,g,8*1024*1024),"MEMLOCK hard limit rejected");
    check(!rxargon::within_budget(8*g,g,8*g,g,2*g),"physical pressure rejected");
    check(!rxargon::within_budget(8*g,4*g,2*g,0,2*g),"cgroup ceiling below operation rejected");
    check(!rxargon::within_budget(8*g,4*g,8*g,4*g,2*g),"cgroup current usage reserves headroom");
    check(!rxargon::within_budget(2*g,2*g,UINT64_MAX,0,2*g),"70 percent physical ceiling enforced");
    check(!rxargon::within_budget(8*g,4*g,8*g,UINT64_MAX,2*g),"no subtraction underflow");
}
void cipher(){
    cifra::SecretKey dek(1280);cifra::Cipher cipher(dek);cifra::IV iv;
    cifra::Bytes plain(1041);for(size_t i=0;i<plain.size();++i)plain[i]=uint8_t(i);
    auto encrypted=cifra::ctr(cipher,iv,plain);check(encrypted!=plain,"CTR changes plaintext");
    check(cifra::ctr(cipher,iv,encrypted)==plain,"1024-byte CTR full block and tail roundtrip");
    cifra::Block block;block[1023]=17;auto c=cipher.encrypt(block);auto p=cipher.decrypt(c);
    check(same(p.data(),block.data(),block.size()),"320-round Feistel inverse retained");
}
void aead(){
    rxsecure::Array<uint8_t,32> raw{};rxsecure::Split key(32);key.set(0,raw.data(),32);
    cifra::Hash nonce{};cifra::AeadTag tag{};cifra::Bytes aad,plain,output{7,8,9};
    auto empty=cifra::aead_seal(key,nonce,aad,plain,tag);
    const uint8_t empty_tag[16]={0x53,0x0f,0x8a,0xfb,0xc7,0x45,0x36,0xb9,0xa9,0x63,0xb4,0xf1,0xc4,0xcb,0x73,0x8b};
    check(empty.empty()&&same(tag.data(),empty_tag,16),"AES-256-GCM empty NIST vector");
    plain.resize(16);auto encrypted=cifra::aead_seal(key,nonce,aad,plain,tag);
    const uint8_t expected[16]={0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18};
    const uint8_t expected_tag[16]={0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19};
    check(same(encrypted.data(),expected,16)&&same(tag.data(),expected_tag,16),"AES-256-GCM one-block NIST vector");
    aad=envelope().base();plain.resize(1041);for(size_t i=0;i<plain.size();++i)plain[i]=uint8_t(i);
    encrypted=cifra::aead_seal(key,nonce,aad,plain,tag);
    check(cifra::aead_open(key,nonce,aad,encrypted,tag,output)&&output==plain,"GCM full canonical header and tail roundtrip");
    bool rejected=true;output={7,8,9};
    for(size_t i=0;i<aad.size();++i){aad[i]^=1;rejected&=!cifra::aead_open(key,nonce,aad,encrypted,tag,output);aad[i]^=1;}
    check(rejected&&output==cifra::Bytes({7,8,9}),"every canonical AAD byte authenticated; output untouched");
    tag[15]^=1;check(!cifra::aead_open(key,nonce,aad,encrypted,tag,output),"GCM tag corruption rejected");tag[15]^=1;
    encrypted[0]^=1;check(!cifra::aead_open(key,nonce,aad,encrypted,tag,output),"GCM ciphertext corruption rejected");encrypted[0]^=1;
    nonce[0]^=1;check(!cifra::aead_open(key,nonce,aad,encrypted,tag,output),"GCM nonce corruption rejected");nonce[0]^=1;
    raw[0]=1;key.set(0,raw.data(),32);check(!cifra::aead_open(key,nonce,aad,encrypted,tag,output),"GCM wrong key rejected");
    check(output==cifra::Bytes({7,8,9}),"GCM failures never release tentative plaintext");
}
uint64_t mock_tpm_value=7; bool mock_tpm_fail=false;
void salts(){
    cifra::Salt input{};input.fill(0x42);salt_rng_mode=1;
    auto a=cifra::hybrid_salt(input,20261017,1,7,9);
    // Independent reference: reports/review39-clocks-recovery-20261104/reference-salt.py
    const uint8_t known[]={0x7b,0x04,0xe1,0x1e,0x88,0x85,0xff,0xb4,0x88,0xca,0xc8,0x5b,0xf4,0x18,0xd9,0xc1,0x1d,0xea,0xb7,0x8a,0xc8,0x7d,0x52,0xa4,0x1d,0x1e,0xd3,0x6d,0x55,0x2f,0x5d,0x49,0xcb,0x7b,0xc3,0x84,0xd4,0xe0,0xad,0xa6,0x9b,0xa9,0x04,0xa5,0xe9,0xb5,0x55,0x02,0xfd,0x82,0x80,0x9f,0x54,0xd0,0x5a,0x9e,0x12,0x89,0x25,0x95,0xac,0x6c,0x81,0x08};
    check(same(a.data(),known,64),"salt independent hashlib known-answer first block");
    auto b=cifra::hybrid_salt(input,20261017,1,7,9);
    check(same(a.data(),b.data(),a.size()),"salt deterministic fixed entropy fixture");
    check(a.size()==1280,"salt retains 1280 bytes");
    auto c=cifra::hybrid_salt(input,20261017,1,7,10);
    check(!same(a.data(),c.data(),a.size()),"salt software sequence domain");
    c=cifra::hybrid_salt(input,20261018,1,7,9);check(!same(a.data(),c.data(),a.size()),"salt date context");
    c=cifra::hybrid_salt(input,20261017,2,7,9);check(!same(a.data(),c.data(),a.size()),"salt group context");
    c=cifra::hybrid_salt(input,20261017,1,8,9);check(!same(a.data(),c.data(),a.size()),"salt user context");
    c=cifra::hybrid_salt(input,20261017,1,7,9,true);check(!same(a.data(),c.data(),a.size()),"salt immutable purpose domain");
    input[1279]^=1;c=cifra::hybrid_salt(input,20261017,1,7,9);check(!same(a.data(),c.data(),a.size()),"salt consumes remote final byte");input[1279]^=1;
    salt_rng_mode=2;rejects([&](){cifra::hybrid_salt(input,0,0,0,0);},"salt refuses unseeded EAGAIN");
    salt_rng_mode=3;rejects([&](){cifra::hybrid_salt(input,0,0,0,0);},"salt refuses zero-length RNG read");
    salt_rng_mode=4;salt_rng_calls=0;c=cifra::hybrid_salt(input,20261017,1,7,9);check(same(a.data(),c.data(),a.size()),"salt retries EINTR and short reads");
    mock_tpm_value=8;
    c=cifra::hybrid_salt(input,20261017,1,7,9);check(!same(a.data(),c.data(),a.size()),"TPM counter changes salt with fixed OS and remote inputs");
    mock_tpm_value=7;mock_tpm_fail=true;
    rejects([&](){cifra::hybrid_salt(input,20261017,1,7,9);},"TPM failure prevents salt generation");
    mock_tpm_fail=false;
    salt_rng_mode=0;
    auto live=cifra::hybrid_salt(input,20261017,1,7,9);
    check(live.size()==1280,"salt real kernel CSPRNG, mock TPM");
}
void salt_wrap(){
    cifra::Salt salt;salt.fill(0x42);
    rxsecure::Array<uint8_t,32> raw;raw.fill(0xa5);rxsecure::Split pepper(32);pepper.set(0,raw.data(),32);
    auto box=cifra::wrap_salt(salt,pepper);auto restored=cifra::unwrap_salt(box,pepper);
    check(same(salt.data(),restored.data(),1280),"salt AES256-KW full roundtrip (without memory-hard pipeline)");
    uint8_t digest[64];blake2b(digest,64,box.data(),box.size(),nullptr,0);
    const char expected[]="4abab508d3d697160379c51dde6ec275a1ba704d2369adef4b5301dc8c98a44f1cd964cb73c67d3448cf5e60b57f665217e09c9f384cf14bc9988d42e98d59cb";
    char actual[129];for(unsigned i=0;i<64;++i)std::snprintf(actual+2*i,3,"%02x",digest[i]);
    check(std::strcmp(actual,expected)==0,"salt wrapping independent Python cryptography reference");
    bool all_rejected=true;
    for(size_t i=0;i<box.size();++i){box[i]^=1;bool rejected=false;try{cifra::unwrap_salt(box,pepper);}catch(const std::exception&){rejected=true;}all_rejected&=rejected;box[i]^=1;}
    check(all_rejected,"salt wrapping rejects corruption at all 1288 positions");
    raw[0]^=1;pepper.set(0,raw.data(),32);
    rejects([&](){cifra::unwrap_salt(box,pepper);},"salt wrapping wrong device pepper rejected");
    auto e=envelope();e.salt=salt;e.salt_box=box;auto wire=e.serialize();
    e.salt.fill(0x77);check(e.serialize()==wire,"plaintext salt never enters serialization");
    auto parsed=cifra::Envelope::parse(wire);
    check(same(parsed.salt_box.data(),box.data(),1288),"wrapped salt canonical parser roundtrip");
    bool zero=true;for(auto x:parsed.salt)zero&=x==0;check(zero,"parser does not expose plaintext salt");
    wire[7]='2';rejects([&](){cifra::Envelope::parse(wire);},"v12 envelope explicitly rejected by v13 parser");
}
void password_prehash(){
    for(size_t length:{size_t(0),size_t(1),size_t(1280),size_t(8193)}){
        cifra::Bytes password(length,0x63);uint8_t salt[32]={1},digest[64],expected[64],actual[64];
        blake2b(digest,64,password.data(),password.size(),nullptr,0);
        argon2_context ctx{};ctx.pwd=password.data();ctx.pwdlen=length;ctx.salt=salt;ctx.saltlen=32;
        ctx.outlen=32;ctx.lanes=4;ctx.m_cost=1048576;ctx.t_cost=4;ctx.version=0x13;
        auto reference=ctx;reference.pwd=digest;reference.pwdlen=64;
        rxa2_initial_hash(expected,&reference,Argon2_id);rxargon::initial_digest(actual,ctx,Argon2_id);
        check(same(expected,actual,64),"variable password prehash equals independent BLAKE2b plus reference H0");
    }
    argon2_context invalid{};invalid.pwdlen=1;uint8_t out[64];
    rejects([&](){rxargon::initial_digest(out,invalid,Argon2_id);},"null nonempty password refused before hashing");
    uint8_t key[32]={0},salt[32]={0};
    rejects([&](){rxargon::derive(key,32,salt,32,out,32,1048576,3,4);},"three passes refused before matrix allocation");
    auto wire=envelope().serialize();wire[7]='3';
    rejects([&](){cifra::Envelope::parse(wire);},"v13 envelope explicitly rejected by v14 parser");
}
void wav_suite(){
    allow_pool=true;wav_fixture_topology=true;
    auto make_cover=[](unsigned channels){
        constexpr size_t frames=80000;
        cifra::Bytes pcm(44+2*channels*frames);
        auto set=[&](size_t pos,uint32_t n,unsigned bytes){
            for(unsigned j=0;j<bytes;++j)pcm[pos+j]=uint8_t(n>>(8*j));
        };
        std::memcpy(pcm.data(),"RIFF",4);set(4,pcm.size()-8,4);
        std::memcpy(pcm.data()+8,"WAVEfmt ",8);set(16,16,4);
        set(20,1,2);set(22,channels,2);set(24,44100,4);
        set(28,44100*channels*2,4);set(32,2*channels,2);set(34,16,2);
        std::memcpy(pcm.data()+36,"data",4);set(40,pcm.size()-44,4);
        uint32_t state=28;
        for(size_t i=0;i<frames;i+=2)for(unsigned ch=0;ch<channels;++ch){
            state=state*1664525u+1013904223u;
            const auto sample=(state>>15)&65534u;
            set(44+(i*channels+ch)*2,sample,2);
            set(44+((i+1)*channels+ch)*2,sample+1,2);
        }
        return pcm;
    };
    cifra::Key raw;raw.fill(11);cifra::SecretKey key(1280);key.capture(raw.data(),raw.size());
    cifra::Target target;target.fill(22);
    rxsecure::Array<uint8_t,32> pepper_value;pepper_value.fill(33);
    rxsecure::Split pepper(32);pepper.capture(pepper_value.data(),32);
    auto inner=envelope().serialize();
    for(unsigned channels:{1u,2u}){
        const auto cover=make_cover(channels);
        cifra::wav::require_capacity(cover,inner.size(),{});
        const auto packed=cifra::wav::pack(cover,inner,key,target,pepper,{});
        check(packed!=cover&&packed.size()==cover.size(),"WAV preserves its length");
        check(std::equal(cover.begin(),cover.begin()+512,packed.begin()),
              "WAV header and its full first block are preserved");
        bool stable=true;
        for(size_t at=0;at<cover.size();at+=512){
            std::array<int,256> counter{};
            for(size_t j=at;j<std::min(at+512,cover.size());++j){
                ++counter[cover[j]];--counter[packed[j]];
            }
            stable&=std::all_of(counter.begin(),counter.end(),[](int x){return x==0;});
        }
        check(stable,"WAV histogram preserved exactly in all aligned blocks");
        const auto recovered=cifra::wav::unpack(packed,key,target,pepper,{});
        check(recovered==inner&&cifra::Envelope::parse(recovered).serialize()==inner,
              "exact RXCIFR15 bytes recover and parse");
        if(channels==1){
            auto damaged=packed;
            for(size_t pos=512;pos<damaged.size();pos+=2)damaged[pos]^=1;
            rejects([&](){cifra::wav::unpack(damaged,key,target,pepper,{});},
                    "edited carrier is rejected even with unchanged normalized PCM");
            target[0]^=1;
            rejects([&](){cifra::wav::unpack(packed,key,target,pepper,{});},
                    "wrong target is rejected");
            target[0]^=1;
            raw[0]^=1;key.capture(raw.data(),raw.size());
            rejects([&](){cifra::wav::unpack(packed,key,target,pepper,{});},
                    "wrong principal key is rejected");
            raw[0]^=1;key.capture(raw.data(),raw.size());
            pepper_value[0]^=1;pepper.capture(pepper_value.data(),32);
            rejects([&](){cifra::wav::unpack(packed,key,target,pepper,{});},
                    "wrong pepper is rejected");
            pepper_value[0]^=1;pepper.capture(pepper_value.data(),32);
        }
    }
    auto silent=make_cover(1);std::fill(silent.begin()+44,silent.end(),0);
    rejects([&](){cifra::wav::require_capacity(silent,inner.size(),{});},
            "insufficient WAV capacity fails before key derivation");
    auto malformed=make_cover(2);malformed[20]=3;
    rejects([&](){cifra::wav::require_capacity(malformed,inner.size(),{});},
            "non-PCM WAV fails before key derivation");
    rejects([&](){cifra::wav::require_capacity(make_cover(1),inner.size(),[]{
        throw std::runtime_error("fixture interrupted");
    });},"WAV work honors cancellation checkpoints");
}
void pool(){
    allow_pool=true;std::atomic<bool> holding{false};std::atomic<unsigned> in{0},peak{0};
    auto run=[&](bool first){
        rxargon::Operation scope;unsigned count=++in;peak.store(std::max(peak.load(),count));
        {rxargon::Matrix one(65536);auto* p=static_cast<uint8_t*>(one.data());p[0]=17;
         rejects([&](){rxargon::Matrix two(65536);},"pool refuses concurrent matrix loan in one operation");}
        if(first){holding=true;std::this_thread::sleep_for(std::chrono::milliseconds(400));}
        --in;
    };
    std::thread first([&](){run(true);});while(!holding)std::this_thread::sleep_for(std::chrono::milliseconds(10));
    std::thread second([&](){run(false);});first.join();second.join();
    check(peak==1,"process pool serializes concurrent operations");
    check(matrix_allocations==2,"one pool allocation per admitted operation, not per KDF");
}
}
// Linker-only: the WAV fixture needs one allowed logical CPU. Production
// and all other suites still require real physical-topology discovery.
extern "C" std::vector<int> __real__ZN7rxargon13physical_cpusEj(unsigned);
extern "C" std::vector<int> __wrap__ZN7rxargon13physical_cpusEj(unsigned lanes){
    if(!wav_fixture_topology||lanes!=1)return __real__ZN7rxargon13physical_cpusEj(lanes);
    cpu_set_t allowed;CPU_ZERO(&allowed);
    if(sched_getaffinity(0,sizeof(allowed),&allowed)==0)
        for(int i=0;i<CPU_SETSIZE;++i)if(CPU_ISSET(i,&allowed))return {i};
    throw std::runtime_error("fixture has no allowed CPU");
}
extern "C" ssize_t __real_rx_direct_getrandom(void*,size_t,unsigned);
// Fixed public clocks isolate existing salt-field comparisons. Fault handling
// and real clock reads are covered separately by salt_clock.cpp.
extern "C" int __wrap_rx_direct_clock_gettime(clockid_t clock,struct timespec* result){
    if(clock==CLOCK_REALTIME_COARSE){result->tv_sec=1700000000;result->tv_nsec=100;return 0;}
    if(clock==CLOCK_MONOTONIC_RAW){result->tv_sec=123456;result->tv_nsec=200;return 0;}
    errno=EINVAL;return -1;
}
extern "C" ssize_t __wrap_rx_direct_getrandom(void* p,size_t n,unsigned flags){
    if(flags!=GRND_NONBLOCK || !salt_rng_mode)return __real_rx_direct_getrandom(p,n,flags);
    if(salt_rng_mode==2){errno=EAGAIN;return -1;}
    if(salt_rng_mode==3)return 0;
    if(salt_rng_mode==4 && salt_rng_calls++==0){errno=EINTR;return -1;}
    size_t count=salt_rng_mode==4?std::min(n,size_t(7)):n;
    std::memset(p,0x24,count);return count;
}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
// This regression is a synthetic admission fixture. Real policy admission and
// event failure paths have separate platform/monitor tests.
extern "C" int __wrap_rx_dma_preflight(){return 0;}
extern "C" int __wrap_getrlimit(FixtureRlimitResource resource,struct rlimit* r){
    int result=__real_getrlimit(resource,r);
    if(!result&&resource==RLIMIT_MEMLOCK&&allow_pool)r->rlim_cur=r->rlim_max=rxargon::OPERATION_BUDGET;
    return result;
}
extern "C" void* __wrap_rx_secure_alloc(size_t n){
    if(n>=rxargon::POOL_BYTES){++matrix_allocations;if(!allow_pool)throw std::runtime_error("unexpected large allocation");}
    return __real_rx_secure_alloc(n);
}
extern "C" long __wrap_syscall(long number,...){
    if(deny_keyring){errno=EPERM;return -1;}
    va_list args;va_start(args,number);
    if(number==SYS_add_key){
        (void)va_arg(args,const char*);auto name=va_arg(args,const char*);auto p=va_arg(args,const uint8_t*);auto n=va_arg(args,size_t);
        long id=next_key++;FakeKey key;key.name=name;key.bytes.assign(p,p+n);keys[id]=key;va_end(args);return id;
    }
    if(number!=SYS_keyctl){va_end(args);errno=ENOSYS;return -1;}
    auto command=va_arg(args,long);auto a=va_arg(args,unsigned long);auto b=va_arg(args,unsigned long);
    auto c=va_arg(args,unsigned long);(void)va_arg(args,unsigned long);va_end(args);
    if(command==KEYCTL_SEARCH){for(auto& pair:keys)if(pair.second.name==reinterpret_cast<const char*>(c))return pair.first;errno=ENOKEY;return -1;}
    auto it=keys.find(a);if(it==keys.end()){errno=ENOKEY;return -1;}auto& key=it->second;
    switch(command){
        case KEYCTL_SETPERM:key.perms=b;return 0;
        case KEYCTL_READ:if(b&&c)std::memcpy(reinterpret_cast<void*>(b),key.bytes.data(),std::min(size_t(c),key.bytes.size()));return key.bytes.size();
        case KEYCTL_DESCRIBE:{char out[256];int n=std::snprintf(out,sizeof(out),"user;%u;%u;%x;%s",unsigned(getuid()),unsigned(getgid()),key.perms,key.name.c_str())+1;
            if(b&&c)std::memcpy(reinterpret_cast<void*>(b),out,std::min(size_t(c),size_t(n)));return n;}
        case KEYCTL_UPDATE:key.bytes.assign(reinterpret_cast<uint8_t*>(b),reinterpret_cast<uint8_t*>(b)+c);return 0;
        case KEYCTL_REVOKE:case KEYCTL_UNLINK:keys.erase(it);return 0;
        default:errno=EINVAL;return -1;
    }
}
int main(int argc,char** argv){try{
    if(argc>2)throw std::invalid_argument("Uso: security-v11-tests [grupo]");
    std::string group=argc>1?argv[1]:"all";
    if(group=="salt"||group=="all")salts();
    if(group=="salt-wrap"||group=="all")salt_wrap();
    if(group=="prehash"||group=="all")password_prehash();
    if(group=="ct"||group=="all")ct();
    if(group=="native"||group=="all")native();
    if(group=="topology"||group=="all")topology_profile();
    if(group=="gate"||group=="all")gate();
    if(group=="budget"||group=="all")budget();
    if(group=="cipher"||group=="all")cipher();
    if(group=="aead"||group=="all")aead();
    if(group=="pool")pool();
    if(group=="padding"||group=="all")padding_wire();
    if(group=="wav"||group=="all")wav_suite();
    if(!checks)throw std::invalid_argument("Grupo de testes desconhecido: "+group);
    std::cout<<"PASS: "<<checks<<" checks; synthetic fixtures, not real HSM/keyring/page-lock certification\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL after "<<checks<<" checks: "<<e.what()<<'\n';return 1;}}

// Linker-only fixture: absent from production CLI/library objects.
extern "C" cifra::tpm::Counter __wrap__ZN5cifra3tpm21next_hardware_counterEv(){
    if(mock_tpm_fail)throw std::runtime_error("fixture TPM failure");
    cifra::tpm::Counter c{};c.name.fill(0x55);c.name[0]=0;c.name[1]=0x0b;c.value=mock_tpm_value;return c;
}

// CPU-only pool entry point shares this fixture's synthetic allocator.
extern "C" void* __wrap_rx_secure_alloc_secret(size_t n) { return __wrap_rx_secure_alloc(n); }
