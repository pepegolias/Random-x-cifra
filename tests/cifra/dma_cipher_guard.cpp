// Actual 320-round Cipher/CTR and AES-256-GCM; public synthetic inputs only.
// This executable substitutes the DMA observer and page-lock calls, never KDF
// costs or production code. It does not establish physical DMA protection.
#include "cifra.hpp"
#include "aead.hpp"
#include "crypto_runtime.hpp"
#include "dma_watch.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>

namespace fixture {
std::atomic<unsigned> polls{0},fail_at{0},live{0},created{0},destroyed{0};
std::atomic<unsigned> unmapped{0},wiped{0};
std::atomic<bool> dirty_unmap{false},dirty_wipe{false},setup_failure{false};
std::atomic<bool> pause_owner{false},owner_paused{false},waiter_observed{false};
std::atomic<bool> fail_waiter{false},release_owner{false};
std::atomic<unsigned> waiter_fail_poll{1};
std::atomic<unsigned> owner_pause_poll{1};
thread_local bool owner_thread=false,waiter_thread=false;
thread_local unsigned waiter_polls=0,owner_polls=0;
unsigned checks=0,scenarios=0;
void demand(bool value,const char* message){++checks;if(!value)throw std::runtime_error(message);}
bool all_zero(const void* memory,size_t size){
    const auto* p=static_cast<const unsigned char*>(memory);
    for(size_t i=0;i<size;++i)if(p[i])return false;
    return true;
}
template<class A,class B> bool same(const A& a,const B& b){
    return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());
}
void arm(unsigned failure=0){polls=0;fail_at=failure;setup_failure=false;}
void wait_for(const std::atomic<bool>& condition,const char* message){
    const auto limit=std::chrono::steady_clock::now()+std::chrono::seconds(4);
    while(!condition.load()){
        if(std::chrono::steady_clock::now()>=limit)throw std::runtime_error(message);
        std::this_thread::yield();
    }
}
void clean(){demand(!dirty_unmap,"secure allocation was not zero before munmap");demand(!dirty_wipe,"wipe returned before zeroing complete region");}
}

namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){
    ++fixture::created;
    if(fixture::setup_failure.load())throw std::runtime_error("synthetic DMA setup failure");
    ++fixture::live;
}
DmaWatch::~DmaWatch() noexcept{--fixture::live;++fixture::destroyed;}
void DmaWatch::check(){
    if(failure_!=DmaWatchFailure::none)throw std::runtime_error("synthetic sticky DMA revocation");
    const unsigned count=++fixture::polls;
    if(fixture::waiter_thread){
        fixture::waiter_observed=true;
        if(++fixture::waiter_polls==fixture::waiter_fail_poll.load()&&fixture::fail_waiter.load()){
            failure_=DmaWatchFailure::relevant_event;
            fixture::release_owner=true;
            throw std::runtime_error("synthetic waiting DMA revocation");
        }
    }
    if(fixture::owner_thread&&++fixture::owner_polls==fixture::owner_pause_poll.load()&&fixture::pause_owner.exchange(false)){
        fixture::owner_paused=true;
        fixture::wait_for(fixture::release_owner,"owner pause timed out");
    }
    if(fixture::fail_at.load()==count){
        failure_=DmaWatchFailure::relevant_event;
        throw std::runtime_error("synthetic DMA revocation");
    }
}
}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
extern "C" int __real_rx_direct_munmap(void*,size_t);
extern "C" int __wrap_rx_direct_munmap(void* p,size_t n){
    ++fixture::unmapped;if(!fixture::all_zero(p,n))fixture::dirty_unmap=true;
    return __real_rx_direct_munmap(p,n);
}
extern "C" void __real_rx_secure_wipe(void*,size_t);
extern "C" void __wrap_rx_secure_wipe(void* p,size_t n){
    __real_rx_secure_wipe(p,n);++fixture::wiped;
    if(!fixture::all_zero(p,n))fixture::dirty_wipe=true;
}

namespace {
using namespace fixture;
enum class CipherApi{encrypt,decrypt,stream,ctr,ctr_empty};
const char* name(CipherApi api){switch(api){case CipherApi::encrypt:return "encrypt";case CipherApi::decrypt:return "decrypt";case CipherApi::stream:return "stream";case CipherApi::ctr:return "ctr";case CipherApi::ctr_empty:return "ctr-empty";}return "unknown";}
cifra::Bytes invoke(CipherApi api,const cifra::Cipher& cipher,const cifra::Block& block,const cifra::Bytes& input){
    if(api==CipherApi::ctr)return cifra::ctr(cipher,block,input);
    if(api==CipherApi::ctr_empty)return cifra::ctr(cipher,block,cifra::Bytes{});
    cifra::Block result;
    switch(api){case CipherApi::encrypt:result=cipher.encrypt(block);break;
    case CipherApi::decrypt:result=cipher.decrypt(block);break;
    case CipherApi::stream:result=cipher.stream(block);break;default:throw std::logic_error("invalid fixture API");}
    return cifra::Bytes(result.begin(),result.end());
}
void cipher_cases(){
    cifra::Key material;for(size_t i=0;i<material.size();++i)material[i]=uint8_t(17+31*i);
    cifra::SecretKey key(material.size());key.set(0,material.data(),material.size());
    cifra::Block block;for(size_t i=0;i<block.size();++i)block[i]=uint8_t(3+7*i);
    cifra::Bytes input(2*1024+17);for(size_t i=0;i<input.size();++i)input[i]=uint8_t(5+19*i);
    arm();unsigned constructor_polls;
    {cifra::Cipher cipher(key);constructor_polls=polls.load();}
    demand(constructor_polls>2,"constructor checks entry, schedule and completion");
    for(unsigned failure=1;failure<=constructor_polls;++failure){
        const unsigned baseline=live.load(),before_unmap=unmapped.load();arm(failure);bool failed=false;
        try{cifra::Cipher cipher(key);}catch(const std::runtime_error&){failed=true;}
        demand(failed&&polls==failure,"constructor revocation reached and propagated");
        demand(live==baseline,"failed constructor releases observer");
        demand(unmapped>before_unmap,"failed constructor destroys derived share allocations");
        clean();++scenarios;
    }
    arm();setup_failure=true;bool setup_rejected=false;
    try{cifra::Cipher cipher(key);}catch(const std::runtime_error&){setup_rejected=true;}
    setup_failure=false;demand(setup_rejected,"constructor observer setup failure refused");++scenarios;
    for(CipherApi api:{CipherApi::encrypt,CipherApi::decrypt,CipherApi::stream,CipherApi::ctr,CipherApi::ctr_empty}){
        arm();unsigned count;
        cifra::Bytes expected;
        {cifra::Cipher cipher(key);arm();expected=invoke(api,cipher,block,input);count=polls.load();}
        demand(count>=2,"API checks entry and completion");
        for(unsigned failure=1;failure<=count;++failure){
            arm();cifra::Cipher cipher(key);cifra::Bytes delivered{0x19,0x27,0x35};
            const auto original=delivered;const unsigned before_unmap=unmapped.load();
            arm(failure);bool failed=false;
            try{delivered=invoke(api,cipher,block,input);}catch(const std::runtime_error&){failed=true;}
            demand(failed&&polls==failure,"every API checkpoint propagates revocation");
            demand(delivered==original,"failed permutation/CTR never publishes partial output");
            demand(cipher.round_key_shares().size()==0,"revoked live cipher destroys derived shares");
            demand(unmapped>before_unmap,"revocation frees and erases share allocations");
            arm();bool sticky=false;
            try{(void)invoke(api,cipher,block,input);}catch(const std::runtime_error&){sticky=true;}
            demand(sticky,"revoked cipher cannot be reused after fixture event clears");
            clean();++scenarios;
        }
        arm();{cifra::Cipher cipher(key);demand(invoke(api,cipher,block,input)==expected,"success output unchanged by injected failures in other instances");}
        std::printf("PASS cipher-api=%s checkpoints=%u\n",name(api),count);
    }
    arm();{
        cifra::Cipher cipher(key);
        demand(same(cipher.decrypt(cipher.encrypt(block)),block),"real 320-round permutation inverse");
        const auto encrypted=cifra::ctr(cipher,block,input);
        demand(encrypted!=input&&cifra::ctr(cipher,block,encrypted)==input,"real CTR full blocks and tail roundtrip");
    }
    demand(live==0,"cipher cases leave no observers");clean();
    std::printf("PASS constructor checkpoints=%u\n",constructor_polls);
}

// GCM reference: AES-ECB is only the block primitive. Counter generation and
// GHASH over GF(2^128) are independently implemented, with no EVP GCM call.
using B16=std::array<uint8_t,16>;
struct Reference{std::vector<uint8_t> ciphertext;B16 tag;};
B16 multiply(B16 x,const B16& h){
    B16 result{},v=h;
    for(unsigned bit=0;bit<128;++bit){
        if(x[bit/8]&(0x80u>>(bit%8)))for(unsigned j=0;j<16;++j)result[j]^=v[j];
        const bool low=(v[15]&1)!=0;
        for(unsigned j=16;j-->0;)v[j]=uint8_t((v[j]>>1)|(j?((v[j-1]&1)<<7):0));
        if(low)v[0]^=0xe1;
    }
    return result;
}
void ghash(B16& state,const B16& h,const uint8_t* bytes,size_t size){
    for(size_t offset=0;offset<size;offset+=16){
        for(size_t i=0;i<std::min<size_t>(16,size-offset);++i)state[i]^=bytes[offset+i];
        state=multiply(state,h);
    }
}
void be64(uint8_t* p,uint64_t value){for(unsigned i=0;i<8;++i)p[7-i]=uint8_t(value>>(8*i));}
Reference reference_gcm(const std::array<uint8_t,32>& key,const cifra::Hash& nonce,const cifra::Bytes& aad,const cifra::Bytes& plain){
    const size_t blocks=(plain.size()+15)/16;
    std::vector<uint8_t> counters((blocks+2)*16),encrypted(counters.size()+16);
    std::copy_n(nonce.begin(),12,counters.begin()+16);counters[31]=1;
    for(size_t i=0;i<blocks;++i){
        auto at=counters.begin()+(i+2)*16;std::copy_n(nonce.begin(),12,at);
        const uint32_t count=uint32_t(i+2);for(unsigned j=0;j<4;++j)at[15-j]=uint8_t(count>>(8*j));
    }
    using Ctx=std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)>;
    Ctx ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);int used=0,tail=0;
    demand(ctx&&EVP_EncryptInit_ex(ctx.get(),EVP_aes_256_ecb(),nullptr,key.data(),nullptr)==1,"reference AES initialization");
    demand(EVP_CIPHER_CTX_set_padding(ctx.get(),0)==1,"reference AES no padding");
    demand(EVP_EncryptUpdate(ctx.get(),encrypted.data(),&used,counters.data(),int(counters.size()))==1&&
           EVP_EncryptFinal_ex(ctx.get(),encrypted.data()+used,&tail)==1&&size_t(used+tail)==counters.size(),"reference AES blocks");
    B16 h{},state{};std::copy_n(encrypted.begin(),16,h.begin());Reference result;
    result.ciphertext.resize(plain.size());for(size_t i=0;i<plain.size();++i)result.ciphertext[i]=plain[i]^encrypted[32+i];
    ghash(state,h,aad.data(),aad.size());ghash(state,h,result.ciphertext.data(),result.ciphertext.size());
    B16 lengths{};be64(lengths.data(),uint64_t(aad.size())*8);be64(lengths.data()+8,uint64_t(plain.size())*8);
    ghash(state,h,lengths.data(),lengths.size());for(unsigned i=0;i<16;++i)result.tag[i]=state[i]^encrypted[16+i];
    return result;
}
void aead_case(size_t aad_size,size_t size){
    std::array<uint8_t,32> raw{};for(unsigned i=0;i<32;++i)raw[i]=uint8_t(11+23*i);
    rxsecure::Split key(raw.size());key.set(0,raw.data(),raw.size());
    cifra::Hash nonce;for(size_t i=0;i<nonce.size();++i)nonce[i]=uint8_t(7+29*i);
    cifra::Bytes aad(aad_size),plain(size);for(size_t i=0;i<aad.size();++i)aad[i]=uint8_t(3+31*i);for(size_t i=0;i<plain.size();++i)plain[i]=uint8_t(5+17*i);
    const auto reference=reference_gcm(raw,nonce,aad,plain);
    cifra::AeadTag tag;arm();auto ciphertext=cifra::aead_seal(key,nonce,aad,plain,tag);const unsigned seal_polls=polls.load();
    demand(same(ciphertext,reference.ciphertext)&&same(tag,reference.tag),"chunked GCM equals independent counter/GHASH reference");
    cifra::Bytes output{0x31,0x42};arm();demand(cifra::aead_open(key,nonce,aad,ciphertext,tag,output)&&output==plain,"chunked GCM valid open");const unsigned open_polls=polls.load();
    const unsigned expected_polls=3+unsigned((aad.size()+65535)/65536+(plain.size()+65535)/65536);
    demand(seal_polls==expected_polls&&open_polls==expected_polls,"AAD and payload are checked in bounded 64 KiB chunks");
    for(bool encrypt:{true,false}){
        const unsigned count=encrypt?seal_polls:open_polls;
        for(unsigned failure=1;failure<=count;++failure){
            cifra::AeadTag supplied_tag=tag,pending_tag;pending_tag.fill(0x6b);
            cifra::Bytes delivered{0x19,0x27,0x35};const auto original=delivered;const auto original_tag=pending_tag;
            arm(failure);bool failed=false;
            try{if(encrypt)delivered=cifra::aead_seal(key,nonce,aad,plain,pending_tag);else (void)cifra::aead_open(key,nonce,aad,ciphertext,supplied_tag,delivered);}
            catch(const std::runtime_error&){failed=true;}
            demand(failed&&polls==failure,"every AEAD checkpoint propagates revocation");
            demand(delivered==original,"AEAD failure preserves caller output");
            demand(same(pending_tag,original_tag)&&same(supplied_tag,tag),"AEAD failure preserves preexisting tags");
            demand(live==0,"AEAD failure destroys observer/context");clean();++scenarios;
        }
    }
    arm();output={0x91,0x82};const auto original=output;auto bad_tag=tag;bad_tag[0]^=1;
    demand(!cifra::aead_open(key,nonce,aad,ciphertext,bad_tag,output)&&output==original,"bad GCM tag never publishes plaintext");
    if(!aad.empty()){aad.back()^=1;demand(!cifra::aead_open(key,nonce,aad,ciphertext,tag,output)&&output==original,"bad final AAD byte never publishes plaintext");aad.back()^=1;}
    if(!ciphertext.empty()){ciphertext.back()^=1;demand(!cifra::aead_open(key,nonce,aad,ciphertext,tag,output)&&output==original,"bad final ciphertext byte never publishes plaintext");}
    clean();std::printf("PASS aead aad=%zu payload=%zu seal-checkpoints=%u open-checkpoints=%u\n",aad_size,size,seal_polls,open_polls);
}
void aead_cases(){
    cifra::crypto::require();std::array<uint8_t,32> zero{};rxsecure::Split key(32);key.set(0,zero.data(),zero.size());cifra::Hash nonce;cifra::AeadTag tag;
    const B16 empty_tag{{0x53,0x0f,0x8a,0xfb,0xc7,0x45,0x36,0xb9,0xa9,0x63,0xb4,0xf1,0xc4,0xcb,0x73,0x8b}};
    const B16 block_tag{{0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19}};
    const B16 block_cipher{{0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18}};
    arm();auto empty=cifra::aead_seal(key,nonce,{}, {},tag);demand(empty.empty()&&same(tag,empty_tag),"NIST AES-256-GCM empty known answer");
    cifra::Bytes plain(16);auto encrypted=cifra::aead_seal(key,nonce,{},plain,tag);demand(same(encrypted,block_cipher)&&same(tag,block_tag),"NIST AES-256-GCM one-block known answer");
    const auto ref=reference_gcm(zero,nonce,{},plain);demand(same(ref.ciphertext,block_cipher)&&same(ref.tag,block_tag),"independent GCM reference matches NIST");
    for(auto sizes:{std::pair<size_t,size_t>{0,0},{0,16},{17,31},{65536,65536},{2*65536+23,2*65536+17}})aead_case(sizes.first,sizes.second);
    for(bool encrypt:{true,false}){arm();setup_failure=true;cifra::Bytes output{8,9};const auto saved=output;auto saved_tag=tag;bool failed=false;
        try{if(encrypt)output=cifra::aead_seal(key,nonce,{},plain,tag);else (void)cifra::aead_open(key,nonce,{},encrypted,tag,output);}catch(const std::runtime_error&){failed=true;}
        setup_failure=false;demand(failed&&output==saved&&same(tag,saved_tag),"AEAD setup failure preserves output and tag");++scenarios;}
}
void concurrent_case(bool revoke_waiter){
    arm();cifra::SecretKey key(1280);cifra::Cipher cipher(key);cifra::Block input;
    input[3]=0x63;auto expected=cipher.encrypt(input);cifra::Block owner_result,waiter_result;
    owner_result.fill(0x33);waiter_result.fill(0x44);
    pause_owner=true;owner_paused=false;waiter_observed=false;release_owner=false;fail_waiter=revoke_waiter;waiter_fail_poll=1;
    std::atomic<bool> owner_failed{false},waiter_failed{false};
    std::thread owner([&](){owner_thread=true;try{owner_result=cipher.encrypt(input);}catch(...){owner_failed=true;}owner_thread=false;});
    try{wait_for(owner_paused,"owner failed to enter protected cipher operation");}
    catch(...){release_owner=true;owner.join();throw;}
    std::thread waiter([&](){waiter_thread=true;try{waiter_result=cipher.encrypt(input);}catch(...){waiter_failed=true;}waiter_thread=false;});
    try{wait_for(waiter_observed,"contending caller did not observe DMA");}
    catch(...){release_owner=true;owner.join();waiter.join();throw;}
    release_owner=true;owner.join();waiter.join();fail_waiter=false;
    if(revoke_waiter){
        demand(waiter_failed&&owner_failed,"waiter revocation reaches active owner before publication");
        demand(std::all_of(owner_result.begin(),owner_result.end(),[](uint8_t x){return x==0x33;})&&std::all_of(waiter_result.begin(),waiter_result.end(),[](uint8_t x){return x==0x44;}),"concurrent revocation preserves both caller results");
        demand(cipher.round_key_shares().size()==0,"owner serializes share erasure after waiter revocation");
    }else demand(!owner_failed&&!waiter_failed&&same(owner_result,expected)&&same(waiter_result,expected),"concurrent callers serialize and retain deterministic output");
    clean();++scenarios;std::printf("PASS concurrent waiter-revocation=%u\n",unsigned(revoke_waiter));
}
void post_lock_revocation(){
    arm();cifra::SecretKey key(1280);cifra::Cipher cipher(key);cifra::IV iv;
    cifra::Bytes owner_result{0x33};cifra::Block waiter_result;waiter_result.fill(0x44);
    pause_owner=true;owner_paused=false;waiter_observed=false;release_owner=false;fail_waiter=true;waiter_fail_poll=2;
    std::atomic<bool> owner_failed{false},waiter_failed{false};std::atomic<unsigned> waiter_count{0};
    // Empty CTR holds the recursive lock at its first check and finishes with
    // only its publication check once released, before the 50 ms lock retry.
    std::thread owner([&](){owner_thread=true;try{owner_result=cifra::ctr(cipher,iv,{});}catch(...){owner_failed=true;}owner_thread=false;});
    try{wait_for(owner_paused,"post-lock owner failed to acquire cipher");}
    catch(...){release_owner=true;owner.join();throw;}
    std::thread waiter([&](){waiter_thread=true;try{waiter_result=cipher.encrypt(iv);}catch(...){waiter_failed=true;}waiter_count=waiter_polls;waiter_thread=false;});
    try{wait_for(waiter_observed,"post-lock waiter failed to observe contention");}
    catch(...){release_owner=true;owner.join();waiter.join();throw;}
    release_owner=true;owner.join();waiter.join();fail_waiter=false;waiter_fail_poll=1;
    demand(!owner_failed&&owner_result.empty(),"previous owner completed before post-acquisition revocation");
    demand(waiter_failed&&waiter_count==2,"waiter observes revocation at post-acquisition checkpoint");
    demand(std::all_of(waiter_result.begin(),waiter_result.end(),[](uint8_t b){return b==0x44;}),"post-acquisition failure preserves caller output");
    demand(cipher.round_key_shares().size()==0,"post-acquisition revocation erases shares without an active owner");
    clean();++scenarios;std::printf("PASS concurrent post-acquisition-revocation\n");
}
void final_owner_revocation(){
    arm();cifra::SecretKey key(1280);cifra::Cipher cipher(key);cifra::Block input;
    input[7]=0x57;arm();auto expected=cipher.encrypt(input);const unsigned last_check=polls.load();
    cifra::Block owner_result,waiter_result;owner_result.fill(0x33);waiter_result.fill(0x44);
    pause_owner=true;owner_pause_poll=last_check;owner_paused=false;waiter_observed=false;release_owner=false;fail_waiter=true;waiter_fail_poll=1;
    std::atomic<bool> owner_failed{false},waiter_failed{false};
    std::thread owner([&](){owner_thread=true;try{owner_result=cipher.encrypt(input);}catch(...){owner_failed=true;}owner_thread=false;});
    try{wait_for(owner_paused,"owner did not reach final DMA checkpoint");}
    catch(...){release_owner=true;owner.join();throw;}
    std::thread waiter([&](){waiter_thread=true;try{waiter_result=cipher.encrypt(input);}catch(...){waiter_failed=true;}waiter_thread=false;});
    try{wait_for(waiter_observed,"final-check contender did not observe revocation");}
    catch(...){release_owner=true;owner.join();waiter.join();throw;}
    release_owner=true;owner.join();waiter.join();fail_waiter=false;owner_pause_poll=1;
    demand(waiter_failed,"final-check waiter revocation propagated");
    demand(std::all_of(waiter_result.begin(),waiter_result.end(),[](uint8_t b){return b==0x44;}),"revoked waiter preserves result");
    // A cooperative final poll cannot retroactively withdraw a result already
    // committed by the owner; either owner outcome must preserve its contract.
    demand(owner_failed?std::all_of(owner_result.begin(),owner_result.end(),[](uint8_t b){return b==0x33;}):same(owner_result,expected),"owner outcome remains atomic at final poll race");
    demand(cipher.round_key_shares().size()==0,"revocation clears shares even after owner's final checkpoint");
    clean();++scenarios;std::printf("PASS concurrent owner-final-check-revocation\n");
}
}
int main(int argc,char** argv){try{
    const bool concurrent_only=argc==2&&std::strcmp(argv[1],"--concurrency")==0;
    if(argc!=1&&!concurrent_only)throw std::invalid_argument("fixture accepts only --concurrency");
    rxsecure::require();if(!concurrent_only){cipher_cases();aead_cases();}
    concurrent_case(false);concurrent_case(true);post_lock_revocation();final_owner_revocation();
    demand(live==0,"all observers destroyed");demand(wiped>0&&unmapped>0,"actual wipe and allocation cleanup observed");clean();
    std::printf("PASS checks=%u scenarios=%u actual-wipes=%u zeroed-unmaps=%u; synthetic DMA/page-lock fixture, real Cipher/CTR/AES, no KDF or physical DMA claim\n",checks,scenarios,wiped.load(),unmapped.load());return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL checks=%u scenarios=%u polls=%u error=%s\n",checks,scenarios,polls.load(),e.what());return 1;}}
