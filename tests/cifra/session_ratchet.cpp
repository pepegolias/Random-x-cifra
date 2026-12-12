// Synthetic sessions; real OpenSSL, AEAD and secure allocators, fixture DMA only.
#include "session_ratchet.hpp"
#include "argon2id_hash.hpp"
#include "crypto_runtime.hpp"
#include "dma_watch.hpp"
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <openssl/sha.h>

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
rxsecure::Split identity(uint8_t byte){
    rxsecure::Array<uint8_t,32> data{};std::fill_n(data.data(),data.size(),byte);
    rxsecure::Split key(32);key.capture(data.data(),data.size());return key;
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
    // Exercise real agreement: this fixture is deterministic but different
    // shared secrets yield different roots. It is not the production KDF.
    rxsecure::Array<uint8_t,64> zeros{},raw{};
    secret->xor_into(raw.data(),zeros.data(),0,zeros.size());
    check(SHA512(raw.data(),raw.size(),out)!=nullptr,"fixture hashes the actual shared seed");
}
int main(){try{
    using namespace cifra;
    crypto::require();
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

    auto alice=identity(11),bob=identity(29),mallory=identity(5);
    const auto alice_pub=session_refresh_identity(alice);
    const auto bob_pub=session_refresh_identity(bob);
    const auto mallory_pub=session_refresh_identity(mallory);
    SessionRatchet sender(root(),sid,0,SessionRole::Send,1),receiver(root(),sid,0,SessionRole::Receive,1);
    SessionRatchet wrong_direction_tx(root(),sid,1,SessionRole::Send,1),
        wrong_direction_rx(root(),sid,1,SessionRole::Receive,1);
    const auto before=argon_calls;
    rejected([&](){sender.begin_authenticated_refresh(alice,bob_pub);},"no authenticated refresh before boundary");
    check(receiver.open(sender.seal(plain),result),"authenticated-refresh session started");
    check(wrong_direction_rx.open(wrong_direction_tx.seal(plain),result),"other direction started");
    rejected([&](){receiver.begin_authenticated_refresh(bob,alice_pub);},"receiver started initiator flow");
    rejected([&](){sender.begin_authenticated_refresh(alice,alice_pub);},"same identity accepted for both parties");
    const auto offer=sender.begin_authenticated_refresh(alice,bob_pub);
    auto altered_offer=offer;altered_offer[0]^=1;
    rejected([&](){receiver.answer_authenticated_refresh(altered_offer,bob,alice_pub);},"changed offer accepted");
    rejected([&](){receiver.answer_authenticated_refresh(offer,bob,mallory_pub);},"wrong pinned initiator accepted");
    rejected([&](){wrong_direction_rx.answer_authenticated_refresh(offer,bob,alice_pub);},"offer crossed directions");
    SessionRatchet different_id_tx(root(),sid2,0,SessionRole::Send,1),
        different_id_rx(root(),sid2,0,SessionRole::Receive,1);
    check(different_id_rx.open(different_id_tx.seal(plain),result),"other session ID started");
    rejected([&](){different_id_rx.answer_authenticated_refresh(offer,bob,alice_pub);},"offer crossed session IDs");
    const auto answer=receiver.answer_authenticated_refresh(offer,bob,alice_pub);
    rejected([&](){receiver.answer_authenticated_refresh(offer,bob,alice_pub);},"duplicate offer accepted during refresh");
    auto altered_answer=answer;altered_answer[31]^=1;
    rejected([&](){sender.confirm_authenticated_refresh(altered_answer);},"changed responder ephemeral key accepted");
    altered_answer=answer;altered_answer.back()^=1;
    rejected([&](){sender.confirm_authenticated_refresh(altered_answer);},"answer without proof of possession accepted");
    check(argon_calls==before,"no Argon2 before peer authentication");
    const auto confirm=sender.confirm_authenticated_refresh(answer);
    check(argon_calls==before+1&&salt_sequence==1&&sender.needs_refresh()&&receiver.needs_refresh(),
        "initiator derives only after authentication, neither installs prematurely");
    rejected([&](){sender.refresh(root(),1);},"legacy refresh bypassed pending handshake");
    rejected([&](){sender.seal(plain);},"sender sent data before authenticated acknowledgement");
    rejected([&](){receiver.accept_authenticated_refresh(cifra::SessionRefreshProof{});},"invalid confirmation accepted");
    const auto ack=receiver.accept_authenticated_refresh(confirm);
    check(argon_calls==before+2&&salt_sequence==1&&sender.needs_refresh()&&!receiver.needs_refresh(),
        "receiver derives and installs only after matching proof");
    rejected([&](){receiver.accept_authenticated_refresh(confirm);},"duplicate confirmation accepted");
    rejected([&](){sender.finish_authenticated_refresh(confirm);},"confirmation reflected as acknowledgement");
    sender.finish_authenticated_refresh(ack);
    rejected([&](){sender.finish_authenticated_refresh(ack);},"replayed acknowledgement accepted");
    check(sender.sequence()==1&&receiver.sequence()==1&&receiver.open(sender.seal(plain),result)&&result==plain,
        "jointly derived root works without resetting sequence");
    const auto next_offer=sender.begin_authenticated_refresh(alice,bob_pub);
    check(next_offer!=offer,"initiator X25519 key is fresh for next refresh");
    rejected([&](){receiver.answer_authenticated_refresh(offer,bob,alice_pub);},"old sequence replayed at next boundary");
    const auto next_answer=receiver.answer_authenticated_refresh(next_offer,bob,alice_pub);
    rejected([&](){sender.confirm_authenticated_refresh(answer);},"answer replayed into new transcript");
    const auto next_confirm=sender.confirm_authenticated_refresh(next_answer);
    const auto next_ack=receiver.accept_authenticated_refresh(next_confirm);
    rejected([&](){sender.finish_authenticated_refresh(ack);},"acknowledgement replayed into new transcript");
    sender.finish_authenticated_refresh(next_ack);
    check(receiver.open(sender.seal(plain),result),"second authenticated refresh integrates with ratchet");
    SessionRatchet failure(root(),sid,1,SessionRole::Send,2);
    inject=true;rejected([&](){failure.seal(plain);},"transport failure not reported");inject=false;
    check(failure.sequence()==1,"failed send burned its sequence");
    rejected([&](){failure.seal(plain);},"invalid session reused after failed send");
    std::printf("PASS %u native ratchet checks, including independent ciphertext vector\n",checks);
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
