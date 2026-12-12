// Synthetic sessions; real OpenSSL, AEAD and secure allocators, fixture DMA only.
#include "session_ratchet.hpp"
#include "argon2id_hash.hpp"
#include "dma_watch.hpp"
#include <cstdio>
#include <cstring>
#include <stdexcept>

namespace {
bool inject=false;
unsigned argon_calls=0;
uint64_t salt_sequence=0;
unsigned checks=0;
void check(bool ok,const char* why){++checks;if(!ok)throw std::runtime_error(why);}
template<class F> void rejected(F f,const char* why){
    bool no=false;try{f();}catch(const std::exception&){no=true;}
    check(no,why);
}
rxsecure::Split root(uint8_t bias=0){
    rxsecure::Array<uint8_t,64> a;
    for(unsigned i=0;i<64;++i)a[i]=uint8_t(i+bias);
    rxsecure::Split s(64);s.capture(a.data(),a.size());return s;
}
}
namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){}
DmaWatch::~DmaWatch()noexcept{}
void DmaWatch::check(){if(inject)throw std::runtime_error("synthetic failed send");}
}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}

extern "C" void __wrap__ZN7rxargon6deriveEPKhmS1_mPhmjjjS1_mPKN8rxsecure5SplitES1_m(
    const uint8_t*,size_t,const uint8_t* salt,size_t salt_size,uint8_t* out,size_t out_size,
    uint32_t memory,uint32_t passes,uint32_t lanes,const uint8_t*,size_t,const rxsecure::Split* secret,
    const uint8_t*,size_t){
    check(memory==rxargon::MEMORY_KIB&&passes==rxargon::PASSES&&lanes==rxargon::LANES,
          "ratchet selects full production Argon2id work factors");
    check(out_size==64&&salt_size>8&&secret&&secret->size()==64,"Argon2id gets shared secret and domain salt");
    salt_sequence=0;
    for(size_t i=salt_size-8;i<salt_size;++i)salt_sequence=(salt_sequence<<8)|salt[i];
    ++argon_calls;
    std::fill_n(out,out_size,uint8_t(0x91));
}
int main(){try{
    using namespace cifra;
    const auto generated=new_session_id();
    check(std::any_of(generated.begin(),generated.end(),[](uint8_t x){return x!=0;}),"generated session ID is nonzero");
    SessionId sid{};sid[0]=0xa7;
    auto bootstrap=session_argon2_root(root(),sid,257);
    check(bootstrap.size()==64&&argon_calls==1&&salt_sequence==257,"fresh root binds current sequence");
    SessionRatchet tx(root(),sid,0,SessionRole::Send,2),rx(root(),sid,0,SessionRole::Receive,2);
    const Bytes plain{'a','b','c'};
    const auto one=tx.seal(plain),two=tx.seal(plain);
    const uint8_t expected[]={0x08,0xc9,0xf1,0xfd,0x0b,0xc5,0x75,0xdc,0xbb,0xbc,0x50,0xdb,0x29,0x0c,0x92,0x8a,0x7e,0xfe,0x69};
    check(one.sequence==0&&two.sequence==1,"expected sequence");
    check(one.ciphertext.size()==3&&!std::memcmp(one.ciphertext.data(),expected,3)
          &&!std::memcmp(one.tag.data(),expected+3,16),"independent HMAC/GCM first-packet vector");
    check(one.ciphertext!=two.ciphertext||!cifra::equal(one.tag.data(),two.tag.data(),16),"per-step separation");
    Bytes result{'x'};
    check(!rx.open(two,result)&&result==Bytes({'x'})&&rx.sequence()==0,"out-of-order rejected before use");
    auto tamper=one;tamper.tag[0]^=1;
    check(!rx.open(tamper,result)&&result==Bytes({'x'})&&rx.sequence()==0,"bad tag does not advance");
    check(rx.open(one,result)&&result==plain&&rx.sequence()==1,"first packet decrypts");
    check(!rx.open(one,result)&&rx.sequence()==1,"replay rejected");
    check(rx.open(two,result)&&result==plain&&rx.needs_refresh()&&tx.needs_refresh(),"refresh boundary reached");
    rejected([&](){tx.seal(plain);},"sender ignored required fresh entropy");
    rejected([&](){rx.open(two,result);},"receiver ignored required fresh entropy");
    rejected([&](){tx.refresh(root(91),1);},"refresh accepted the wrong sequence");
    tx.refresh(root(91),2);rx.refresh(root(91),2);
    rejected([&](){rx.refresh(root(91),2);},"duplicate refresh accepted");
    const auto three=tx.seal(plain);
    check(three.sequence==2&&rx.open(three,result)&&result==plain,"refresh preserves monotonic counter");

    SessionRatchet other(root(),sid,1,SessionRole::Receive,2);
    check(!other.open(one,result),"opposite direction key/authentication domain");
    SessionId sid2=sid;sid2[1]=1;
    SessionRatchet elsewhere(root(),sid2,0,SessionRole::Receive,2);
    check(!elsewhere.open(one,result),"different session key/authentication domain");
    rejected([&](){elsewhere.seal(plain);},"receiver was used for sealing");
    SessionRatchet diverged_tx(root(),sid2,1,SessionRole::Send,1),
        diverged_rx(root(),sid2,1,SessionRole::Receive,1);
    auto start=diverged_tx.seal(plain);check(diverged_rx.open(start,result),"second synthetic session started");
    diverged_tx.refresh(root(5),1);diverged_rx.refresh(root(7),1);
    check(!diverged_rx.open(diverged_tx.seal(plain),result)&&diverged_rx.sequence()==1,"mismatched fresh inputs rejected");
    SessionRatchet failure(root(),sid,1,SessionRole::Send,2);
    inject=true;rejected([&](){failure.seal(plain);},"transport failure not reported");inject=false;
    check(failure.sequence()==1,"failed send burned its sequence");
    rejected([&](){failure.seal(plain);},"invalid session reused after failed send");
    std::printf("PASS %u native ratchet checks, including independent ciphertext vector\n",checks);
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
