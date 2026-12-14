#include "argon2_gpu_stream.hpp"
#include "padding_payload.hpp"
#include "cifra.hpp"
#include "aead.hpp"
#include "blake2/blake2.h"
#include "salt.hpp"
#include "argon2id_hash.hpp"
#include "cpu_hardening.hpp"
#include "wide_state.hpp"
#include "randomx.h"
#include "memory_pool.hpp"
#include <algorithm>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <thread>
#include <chrono>


namespace cifra {
extern "C" int rx_constant_time_equal(const uint8_t*,const uint8_t*,size_t);
void wipe(void* data, size_t size) noexcept {
    rx_secure_wipe(data,size);
}
uint64_t load64(const uint8_t* p) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) v |= uint64_t(p[i]) << (8*i);
    return v;
}
void store64(uint8_t* p, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) p[i] = uint8_t(v >> (8*i));
}
static uint32_t load32(const uint8_t* p) {
    return uint32_t(p[0]) | uint32_t(p[1])<<8 | uint32_t(p[2])<<16 | uint32_t(p[3])<<24;
}
static void put32(Bytes& out, uint32_t v) {
    for (unsigned i=0;i<4;++i) out.push_back(uint8_t(v>>(8*i)));
}
static void put64(Bytes& out, uint64_t v) {
    for (unsigned i=0;i<8;++i) out.push_back(uint8_t(v>>(8*i)));
}
template<class T> static void append(Bytes& out, const T& data) {
    out.insert(out.end(), data.begin(), data.end());
}
bool equal(const uint8_t* a, const uint8_t* b, size_t n) {
    return rx_constant_time_equal(a,b,n)!=0;
}
Hash hash(const char* domain,const uint8_t* data,size_t size){
    Hash out{};rxargon::hash(domain,data,size,out.data(),out.size());return out;
}

struct KeyGuard {
    Key value{};
    ~KeyGuard() { wipe(value.data(), value.size()); }
};
struct HashGuard {
    Hash value{};
    ~HashGuard() { wipe(value.data(), value.size()); }
};
struct BytesGuard {
    Bytes value;
    ~BytesGuard() { wipe(value.data(), value.size()); }
};
void argon2id(const uint8_t* key,size_t key_size,const uint8_t* salt,size_t salt_size,
             uint8_t* out,size_t out_size,uint32_t memory,uint32_t passes,uint32_t lanes){
    rxargon::derive(key,key_size,salt,salt_size,out,out_size,memory,passes,lanes);
}

static uint8_t xtime(uint8_t x) { return uint8_t((x<<1)^((x&128)?0x1b:0)); }
static uint8_t mul(uint8_t a, uint8_t b) {
    uint8_t r=0;
    for(unsigned i=0;i<8;++i){ if(b&1) r^=a; a=xtime(a); b>>=1; }
    return r;
}
static uint8_t sbox(uint8_t x) {
    uint8_t a=x, r=1;
    for(unsigned power=254;power;power>>=1){ if(power&1)r=mul(r,a); a=mul(a,a); }
    auto rot=[](uint8_t v,unsigned n){return uint8_t((v<<n)|(v>>(8-n)));};
    return uint8_t(r^rot(r,1)^rot(r,2)^rot(r,3)^rot(r,4)^0x63);
}
std::unique_lock<std::recursive_timed_mutex> Cipher::lock_dma() const {
    std::unique_lock<std::recursive_timed_mutex> lock(dma_mutex_,std::defer_lock);
    if(lock.try_lock())return lock;
    // Contending callers retain caller-owned inputs while the owner works.
    // Observe independently; never clear shares concurrently with their use.
    try {
        rxplatform::DmaWatch waiting;
        do { waiting.check(); }
        while(!lock.try_lock_for(std::chrono::milliseconds(50)));
        waiting.check();
    } catch (...) {
        revoked_.store(true,std::memory_order_release);
        // The owner may already be returning past its last checkpoint.
        // Synchronize its completion before erasing and reporting failure.
        if(!lock.owns_lock())lock.lock();
        keys_.clear();masks_.clear();input_mask_.clear();
        throw;
    }
    return lock;
}
void Cipher::check_dma() const {
    try {
        if(revoked_.load(std::memory_order_acquire))
            throw std::runtime_error("Cipher revogado por evento DMA");
        dma_watch_.check();
        if(revoked_.load(std::memory_order_acquire))
            throw std::runtime_error("Cipher revogado por evento DMA");
    }
    catch (...) {
        revoked_.store(true,std::memory_order_release);
        // A revoked but still-live Cipher must not retain derived shares.
        keys_.clear();masks_.clear();input_mask_.clear();
        throw;
    }
}
Cipher::Cipher(const SecretKey& material) {
    check_dma();
    if(material.size()!=1280)throw std::invalid_argument("DEK deve ter 1280 bytes");
    std::array<uint8_t,256> sb{};
    for(unsigned j=0;j<256;++j) sb[j]=sbox(uint8_t(j));
    uint8_t rc=1;
    for(uint32_t i=0;i<ROUNDS;++i) {
        if(i%32==0)check_dma();
        rxsecure::Array<uint8_t,4> x{};
        // Wi is reconstructed and consumed entirely by the assembly kernel.
        uint32_t first=rx_split_schedule(material.share_a(i*4),material.share_b(i*4),sb.data(),rc,4*i+1);
        for(unsigned k=0;k<4;++k)x[k]=uint8_t(first>>(8*k));
        rxsecure::Guard first_guard(&first,sizeof(first));
        rc=xtime(rc);keys_.set(i*16,x.data(),4);
        for(uint32_t j=1;j<4;++j) {
            uint32_t n=4*i+j+1;
            rxsecure::Array<uint8_t,4> g{uint8_t(sb[x[1]]^rc^uint8_t(n>>24)),
                uint8_t(sb[x[2]]^uint8_t(n>>16)),uint8_t(sb[x[3]]^uint8_t(n>>8)),
                uint8_t(sb[x[0]]^uint8_t(n))};
            rc=xtime(rc);
            for(unsigned k=0;k<4;++k) x[k]=j?uint8_t(x[k]^g[k]):g[k];
            keys_.set(i*16+4*j,x.data(),4);
            wipe(g.data(),g.size());
        }
        wipe(x.data(),x.size());
    }
    for(uint32_t i=0;i<ROUNDS;++i){
        if(i%32==0)check_dma();
        const char domain[]="RXC/ROUND/v15";
        Bytes prefix(domain,domain+sizeof(domain)-1);put32(prefix,i);
        rxsecure::Split input(prefix.size()+16);input.set(0,prefix.data(),prefix.size());
        input.copy(prefix.size(),keys_,i*16,16);
        Bytes mask=rxsecure::split_blake_long(input,1024);
        masks_.set(i*1024,mask.data(),mask.size());
    }
    const char domain[]="RXC/PRE/v15";
    rxsecure::Split input(sizeof(domain)-1+material.size());
    input.set(0,reinterpret_cast<const uint8_t*>(domain),sizeof(domain)-1);
    input.copy(sizeof(domain)-1,material,0,material.size());
    Bytes mask=rxsecure::split_blake_long(input,1024);input_mask_.capture(mask.data(),mask.size());
    check_dma();
}
Cipher::~Cipher() = default;
using Half=rxsecure::Array<uint8_t,512>;
static Half f(const Half& right,const rxsecure::Split& masks,size_t at){
    Block x{};std::copy(right.begin(),right.end(),x.begin());
    Block r;masks.xor_into(r.data(),x.data(),at,1024);
    Block g=permute1024(r);for(size_t i=0;i<1024;++i)g[i]^=r[i];
    Half out;
    for(size_t i=0;i<out.size();++i)out[i]=g[i]^g[i+out.size()];
    wipe(x.data(),x.size());wipe(g.data(),g.size());return out;
}
Block Cipher::encrypt(Block input) const {
    auto lock=lock_dma();
    check_dma();
    Half l,r;
    std::copy_n(input.begin(),512,l.begin());std::copy_n(input.begin()+512,512,r.begin());
    for(uint32_t i=0;i<ROUNDS;++i){
        if(i%32==0)check_dma();
        Half next=f(r,masks_,i*1024);
        for(size_t j=0;j<512;++j)next[j]^=l[j];
        l=r;r=next;wipe(next.data(),next.size());
    }
    std::copy(l.begin(),l.end(),input.begin());std::copy(r.begin(),r.end(),input.begin()+512);
    wipe(l.data(),l.size());wipe(r.data(),r.size());check_dma();return input;
}
Block Cipher::decrypt(Block input) const {
    auto lock=lock_dma();
    check_dma();
    Half l,r;
    std::copy_n(input.begin(),512,l.begin());std::copy_n(input.begin()+512,512,r.begin());
    for(uint32_t i=ROUNDS;i-->0;){
        if(i%32==0)check_dma();
        Half next=f(l,masks_,i*1024);
        for(size_t j=0;j<512;++j)next[j]^=r[j];
        r=l;l=next;wipe(next.data(),next.size());
    }
    std::copy(l.begin(),l.end(),input.begin());std::copy(r.begin(),r.end(),input.begin()+512);
    wipe(l.data(),l.size());wipe(r.data(),r.size());check_dma();return input;
}
Block Cipher::stream(const Block& counter) const {
    auto lock=lock_dma();
    check_dma();
    // Same R is used before P/Feistel and immediately after Feistel.
    Block r;
    input_mask_.xor_into(r.data(),counter.data(),0,r.size());
    Block z=permute1024(r);
    z=encrypt(z);
    for(size_t i=0;i<z.size();++i)z[i]^=r[i];
    wipe(r.data(),r.size());check_dma();return z;
}

bool valid_day(uint32_t day){
    uint32_t y=day/10000,m=day/100%100,d=day%100;
    if(y<1970||y>9999||m<1||m>12||d<1)return false;
    const unsigned lengths[]={31,28,31,30,31,30,31,31,30,31,30,31};
    unsigned max=lengths[m-1]+(m==2&&y%4==0&&(y%100!=0||y%400==0));
    return d<=max;
}
uint32_t parse_day(const std::string& text){
    if(text.size()!=10||text[4]!='-'||text[7]!='-')throw std::invalid_argument("Data deve ser YYYY-MM-DD");
    uint32_t day=0;
    for(size_t i=0;i<text.size();++i){if(i==4||i==7)continue;
        if(text[i]<'0'||text[i]>'9')throw std::invalid_argument("Data invalida");
        day=day*10+uint32_t(text[i]-'0');}
    if(!valid_day(day))throw std::invalid_argument("Data de calendario invalida");
    return day;
}
static void validate_assignment(const IvAssignment& a){
    if(!valid_day(a.day)||!a.group||!a.user)throw std::invalid_argument("IV requer data, grupo e usuario validos");
}
Bytes IvAssignment::serialize() const {
    validate_assignment(*this);
    Bytes out{'R','X','I','V','0','0','1','5'};
    put32(out,day);put32(out,group);put32(out,user);append(out,base);return out;
}
IvAssignment IvAssignment::parse(const Bytes& data){
    if(data.size()!=IV_ASSIGNMENT_SIZE||!equal(data.data(),reinterpret_cast<const uint8_t*>("RXIV0015"),8))throw std::invalid_argument("Ficha de IV8192 invalida; use iv-derive da versao 15");
    IvAssignment a;a.day=load32(data.data()+8);a.group=load32(data.data()+12);a.user=load32(data.data()+16);
    std::copy_n(data.data()+20,a.base.size(),a.base.begin());validate_assignment(a);return a;
}
IvAssignment derive_user_iv(const IV& root,uint32_t day,uint32_t group,uint32_t user){
    IvAssignment a;a.day=day;a.group=group;a.user=user;validate_assignment(a);
    rxargon::Operation admission;
    BytesGuard input;append(input.value,root);put32(input.value,day);put32(input.value,group);
    IV intermediate{};
    rxargon::hash("RXC/IVGROUP/v15",input.value.data(),input.value.size(),intermediate.data(),intermediate.size());
    wipe(input.value.data(),input.value.size());input.value.clear();
    append(input.value,intermediate);put32(input.value,day);put32(input.value,group);put32(input.value,user);
    rxargon::hash("RXC/IVUSER/v15",input.value.data(),input.value.size(),a.base.data(),a.base.size());
    wipe(intermediate.data(),intermediate.size());return a;
}
IV message_iv(const IvAssignment& a,uint32_t sequence){
    validate_assignment(a);IV out=a.base;
    for(unsigned i=0;i<4;++i)out[out.size()-4+i]^=uint8_t(sequence>>(24-8*i));
    return out;
}
Bytes ctr(const Cipher& cipher,const IV& iv,const Bytes& input){
    if(input.size()>MAX_PAYLOAD)throw std::invalid_argument("Limite de payload CTR excedido");
    auto lock=cipher.lock_dma();
    cipher.check_dma();
    Bytes output(input.size());Block counter=iv;
    for(size_t offset=0;offset<input.size();offset+=counter.size()){
        cipher.check_dma();
        // Increment the entire 8192-bit counter, preserving carries across bytes.
        // Reduction modulo 2^8192 is intentional; the 64 MiB limit prevents a
        // repeated counter within one file, including near the wrap boundary.
        for(size_t i=counter.size();i-->0;){if(++counter[i])break;}
        Block stream=cipher.stream(counter);
        for(size_t i=0;i<std::min(counter.size(),input.size()-offset);++i)output[offset+i]=input[offset+i]^stream[i];
        wipe(stream.data(),stream.size());
    }
    cipher.check_dma();return output;
}

Bytes Envelope::base() const {
    Bytes out{'R','X','C','I','F','R','1','5'};
    if(version==WIDE_FORMAT_VERSION)out[7]='8';
    else if(version==GRAPH_FORMAT_VERSION)out[7]='7';
    else if(version==PQ_FORMAT_VERSION)out[7]='6';
    else if(version!=FORMAT_VERSION)throw std::invalid_argument("Versao de arquivo invalida");
    for(uint32_t n:{version,MEMORY_KIB,PASSES,policy.lanes})put32(out,n);
    put64(out,plain_size | (padded ? padding::flag : uint64_t{0}) |
               (gpu_stream29 ? rxargon::gpu_stream::flag : uint64_t{0}));
    append(out,salt_box);append(out,challenge);
    for(uint32_t n:{day,group,user,sequence})put32(out,n);
    append(out,iv);
    append(out,policy.serialize());
    if(version==WIDE_FORMAT_VERSION){append(out,root_nonce);append(out,kdk_nonce);}
    put64(out,pow_nonce);append(out,gate);
    return out;
}
Bytes Envelope::serialize() const {
    Bytes out=base();append(out,ciphertext);append(out,tag);if(version==FORMAT_VERSION)append(out,aead_tag);return out;
}
Envelope Envelope::parse(const Bytes& data) {
    if(data.size()<HEADER_SIZE+32 || !equal(data.data(),reinterpret_cast<const uint8_t*>("RXCIFR1"),7) || (data[7]<'5'||data[7]>'8'))
        throw std::runtime_error("Falha de autenticacao");
    auto p=data.data();
    const uint32_t version=uint32_t(data[7]-'0')+10;
    const size_t header=header_size(version);
    if(load32(p+8)!=version || load32(p+12)!=MEMORY_KIB || load32(p+16)!=PASSES || load32(p+20)<1 || load32(p+20)>64)
        throw std::runtime_error("Falha de autenticacao");
    Envelope e;e.version=version;
    const uint64_t wire=load64(p+24);
    e.padded=(wire&padding::flag)!=0;
    e.gpu_stream29=(wire&rxargon::gpu_stream::flag)!=0;
    e.plain_size=wire&~(padding::flag|rxargon::gpu_stream::flag);
    if((!e.padded&&e.plain_size>MAX_PLAIN)||
       (e.padded&&(e.plain_size<padding::block_size||e.plain_size>MAX_PAYLOAD||
                   e.plain_size%padding::block_size)))
        throw std::runtime_error("Falha de autenticacao");
    size_t cipher_size=size_t(e.plain_size);
    if(data.size()!=header+cipher_size+(version==FORMAT_VERSION?48:32)) throw std::runtime_error("Falha de autenticacao");
    std::copy_n(p+32,e.salt_box.size(),e.salt_box.begin());std::copy_n(p+1320,32,e.challenge.begin());
    e.day=load32(p+1352);e.group=load32(p+1356);e.user=load32(p+1360);e.sequence=load32(p+1364);
    if(!valid_day(e.day)||!e.group||!e.user)throw std::invalid_argument("Falha de autenticacao");
    std::copy_n(p+1368,e.iv.size(),e.iv.begin());
    e.policy=Policy::parse(Bytes(p+2392,p+2520));
    if(version==WIDE_FORMAT_VERSION){
        std::copy_n(p+2520,32,e.root_nonce.begin());
        std::copy_n(p+2552,32,e.kdk_nonce.begin());
    }
    e.pow_nonce=load64(p+header-40);
    if(load32(p+20)!=e.policy.lanes||(graph_format(version)&&e.policy.lanes<4))throw std::runtime_error("Falha de autenticacao");
    std::copy_n(p+header-32,32,e.gate.begin());
    e.ciphertext.assign(p+header,p+header+cipher_size);
    std::copy_n(p+header+cipher_size,32,e.tag.begin());
    if(version==FORMAT_VERSION)std::copy_n(p+header+cipher_size+32,16,e.aead_tag.begin());
    return e;
}
Bytes work_block(const Envelope& e){
    const char domain[]="RXC/BLOCK/v15";
    Bytes out(domain,domain+std::strlen(domain));
    if(e.version!=FORMAT_VERSION)out.back()=char('0'+e.version%10);
    Bytes base=e.base();append(out,base);return out;
}
static Key randomx_result(const Bytes& input,const Key& root,bool portable){
    return rxwide::randomx(root,input.data(),input.size(),portable);
}
using Digest64=rxsecure::Array<uint8_t,64>;
static void pq_argon(const char* label,const Bytes& input,const Salt& salt,Digest64& argon){
    Digest64 salt64{};
    Bytes encoded(label,label+std::strlen(label)+1);
    append(encoded,salt);
    if(blake2b(salt64.data(),salt64.size(),encoded.data(),encoded.size(),nullptr,0))
        throw std::runtime_error("Falha de salt Argon2id");
    rxargon::derive(input.data(),input.size(),salt64.data(),salt64.size(),argon.data(),argon.size());
}
static void pq_wide_kdf(const char* label,const Bytes& input,const Salt& salt,uint8_t* out,size_t n){
    Digest64 argon{};
    pq_argon(label,input,salt,argon);
    Bytes encoded(label,label+std::strlen(label)+1);append(encoded,argon);
    if(blake2b_long(out,n,encoded.data(),encoded.size()))throw std::runtime_error("Falha de expansao KDF v16");
}
static Target target_commitment(const Key& result,const Bytes& block,const Salt& salt,uint32_t version){
    BytesGuard input;append(input.value,result);append(input.value,block);
    Target out{};
    if(version!=FORMAT_VERSION)pq_wide_kdf("RXC/TARGET/v16",input.value,salt,out.data(),out.size());
    else rxargon::hash("RXC/TARGET/v15",input.value.data(),input.value.size(),out.data(),out.size());
    return out;
}
static rxsecure::DerivedKeys cipher_keys(const Key& root,const Key& result,const Target& target,const Bytes& block,const Salt& salt,const Envelope& e){
    const auto version=e.version;
    BytesGuard context;append(context.value,root);append(context.value,target);append(context.value,block);
    rxsecure::Split kdk(1280);
    {
        Key pre=version!=FORMAT_VERSION
            ?rxwide::argon_v16(result,salt.data(),salt.size(),context.value.data(),context.value.size())
            :rxwide::argon(result,"RXC/WIDE-KDK/v15",context.value.data(),context.value.size());
        Bytes input(pre.begin(),pre.end());append(input,block);
        if(version==WIDE_FORMAT_VERSION){
            Digest64 argon{};
            pq_argon("RXC/KDK/v18",input,salt,argon);
            rxsecure::Split wide_input(pre.size());
            wide_input.capture(pre.data(),pre.size());
            kdk=rxsecure::derive_wide_v18(rxsecure::WideRole::kdk,wide_input,e.kdk_nonce,
                                          argon.data(),argon.size());
        }else{
            Key output;
            if(version!=FORMAT_VERSION)pq_wide_kdf("RXC/KDK/v16",input,salt,output.data(),output.size());
            else rxargon::hash("RXC/KDK/v15",input.data(),input.size(),output.data(),output.size());
            kdk.capture(output.data(),output.size());
        }
    }
    if(version==WIDE_FORMAT_VERSION)
        return rxsecure::partition_keys_v18(std::move(kdk),e.kdk_nonce,block.data(),block.size());
    return rxsecure::partition_keys(std::move(kdk),block.data(),block.size());
}
static void validate_envelope(const Envelope& e){
    if((!e.padded&&e.plain_size>MAX_PLAIN)||
       (e.padded&&(e.plain_size<padding::block_size||e.plain_size>MAX_PAYLOAD||
                   e.plain_size%padding::block_size))||
       !valid_day(e.day)||!e.group||!e.user)
        throw std::invalid_argument("Falha de autenticacao");
}
static Hash authentication(const Envelope& e,const rxsecure::Split& mac_key,const Target& target){
    Hash out{};BytesGuard input;input.value=e.base();append(input.value,target);append(input.value,e.ciphertext);append(input.value,e.aead_tag);
    rxargon::keyed_hash_split("RXC/TAG/v15",input.value.data(),input.value.size(),mac_key,out.data(),out.size());
    return out;
}

Envelope seal(Envelope e,const SecretKey& key,const Bytes& plain,Target& secret_target,const IvAssignment& assignment,uint32_t sequence,const Access& access,bool portable){
    return seal(std::move(e),key,plain,secret_target,assignment,sequence,access,portable,{});
}
Envelope seal(Envelope e,const SecretKey& key,const Bytes& plain,Target& secret_target,const IvAssignment& assignment,uint32_t sequence,const Access& access,bool portable,const timeguard::Check& check){
    if(access.policy().lanes!=rxargon::topology_lanes())throw std::runtime_error("Politica nao corresponde aos nucleos fisicos disponiveis; assine novo perfil");
    if(e.padded)(void)padding::original_size(plain.data(),plain.size(),MAX_PLAIN);
    else if(plain.size()>MAX_PLAIN)throw std::runtime_error("Limite por arquivo: 64 MiB");
    e.version=WIDE_FORMAT_VERSION;
    if(access.policy().lanes<4)throw std::runtime_error("RXCIFR18 requer pelo menos quatro faixas isoladas");
    e.plain_size=plain.size();
    e.day=assignment.day;e.group=assignment.group;e.user=assignment.user;e.sequence=sequence;
    e.iv=message_iv(assignment,sequence);
    validate_envelope(e);
    e.salt=hybrid_salt(e.salt,e.day,e.group,e.user,e.sequence,false,check,&access.pepper());
    e.salt_box=wrap_salt(e.salt,access.pepper());
    rx_secure_random(e.root_nonce.data(),e.root_nonce.size());
    rx_secure_random(e.kdk_nonce.data(),e.kdk_nonce.size());
    prepare_gate(e,access);
    const Bytes aad=e.base();
    rxargon::BoundContext bound(access.pepper(),aad.data(),aad.size(),e.policy.lanes,e.policy.cache_lanes,graph_format(e.version),e.gpu_stream29);
    rxargon::Operation admission;
    const Bytes block=work_block(e);
    KeyGuard root;root.value=initial_state_v18(key,e.salt,e.root_nonce);
    KeyGuard rx;rx.value=randomx_result(block,root.value,portable);
    KeyGuard target;target.value=target_commitment(rx.value,block,e.salt,e.version);
    auto keys=cipher_keys(root.value,rx.value,target.value,block,e.salt,e);
    Cipher cipher(keys.dek);keys.dek.clear();
    Bytes inner=ctr(cipher,e.iv,plain);
    e.ciphertext=pq_stream(keys.aead,e.challenge,inner);keys.aead.clear();
    e.tag=pq_tag(keys.mac,aad,Bytes(target.value.begin(),target.value.end()),e.ciphertext);
    wipe(e.salt.data(),e.salt.size());
    admission.check_dma();
    secret_target=target.value;return e;
}
bool unlock(const Envelope& e,const SecretKey& key,const Target& secret_target,Bytes& plain,const Access& access,bool portable){
    return unlock(e,key,secret_target,plain,access,portable,{});
}
bool unlock(const Envelope& e,const SecretKey& key,const Target& secret_target,Bytes& plain,const Access& access,bool portable,const timeguard::Check& check){
    validate_envelope(e);
    if(e.ciphertext.size()!=e.plain_size)
        throw std::invalid_argument("Falha de autenticacao");
    verify_gate(e,access);
    rxplatform::DmaWatch delay_watch;
    timeguard::admit("archive-unlock",[&]{
        delay_watch.check();
        if(check)check();
    },&access.pepper());
    Salt recovered_salt=unwrap_salt(e.salt_box,access.pepper());
    const Bytes aad=e.base();
    rxargon::BoundContext bound(access.pepper(),aad.data(),aad.size(),e.policy.lanes,e.policy.cache_lanes,graph_format(e.version),e.gpu_stream29);
    rxargon::Operation admission;
    const Bytes block=work_block(e);
    KeyGuard root;root.value=e.version==WIDE_FORMAT_VERSION
        ?initial_state_v18(key,recovered_salt,e.root_nonce):initial_state(key,recovered_salt);
    KeyGuard rx;rx.value=randomx_result(block,root.value,portable);
    KeyGuard commitment;commitment.value=target_commitment(rx.value,block,recovered_salt,e.version);
    const bool target_ok=equal(commitment.value.data(),secret_target.data(),secret_target.size());
    auto keys=cipher_keys(root.value,rx.value,secret_target,block,recovered_salt,e);
    Hash tag=e.version!=FORMAT_VERSION
        ?pq_tag(keys.mac,aad,Bytes(secret_target.begin(),secret_target.end()),e.ciphertext)
        :authentication(e,keys.mac,secret_target);
    const bool tag_ok=equal(tag.data(),e.tag.data(),32);
    if(!(target_ok & tag_ok))return false;
    Bytes inner;
    if(e.version!=FORMAT_VERSION)inner=pq_stream(keys.aead,e.challenge,e.ciphertext);
    else if(!aead_open(keys.aead,e.challenge,aad,e.ciphertext,e.aead_tag,inner))return false;
    keys.aead.clear();
    Cipher cipher(keys.dek);keys.dek.clear();BytesGuard recovered_guard;
    recovered_guard.value=ctr(cipher,e.iv,inner);
    if(e.padded){
        size_t original;
        try{original=padding::original_size(recovered_guard.value.data(),recovered_guard.value.size(),MAX_PLAIN);}
        catch(const std::invalid_argument&){return false;}
        wipe(recovered_guard.value.data()+original,recovered_guard.value.size()-original);
        recovered_guard.value.resize(original);
    }
    admission.check_dma();plain.swap(recovered_guard.value);return true;
}
}
