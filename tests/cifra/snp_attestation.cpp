#include "snp_attestation.hpp"
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <openssl/evp.h>
#include <stdexcept>
namespace {
unsigned n=0;
void check(bool ok,const char* note){if(!ok)throw std::runtime_error(note);++n;}
cifra::Bytes load(const std::string& name){
    std::ifstream f(name,std::ios::binary);
    if(!f)throw std::runtime_error("fixture missing");
    return cifra::Bytes(std::istreambuf_iterator<char>(f),{});
}
}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
int main(int argc,char** argv){try{
    if(argc!=2)return 3;
    using namespace cifra;
    using namespace cifra::snp;
    const std::string root=std::string(argv[1])+"/";
    const auto authority=load(root+"authority"),cert=load(root+"vcek"),p=load(root+"policy"),r=load(root+"quote");
    const auto not_debug=load(root+"debug-policy");
    const auto wrong_tcb=load(root+"bad-tcb");
    Digest binary{};binary.fill(0x76);Challenge nonce{};nonce.fill(0xa3);
    constexpr roughtime::Interval now{1797029999,1797030001};
    check(verify(p,authority,cert,r,binary,nonce,now),"valid signed authority and synthetic AMD-format signature");
    auto a=authority;a[0]^=1;check(!verify(p,a,cert,r,binary,nonce,now),"wrong authorization signer");
    auto policy=p;policy[50]^=1;check(!verify(policy,authority,cert,r,binary,nonce,now),"policy tampering detected");
    auto c=cert;c.back()^=1;check(!verify(p,authority,c,r,binary,nonce,now),"certificate pin enforced");
    auto q=r;q[672]^=1;check(!verify(p,authority,cert,q,binary,nonce,now),"quote signature tampering detected");
    check(!verify(p,authority,cert,r,binary,nonce,{1797032000,1797032001}),"expired policy rejected");
    check(!verify(p,authority,cert,r,binary,nonce,{1797030490,1797030500}),"policy expires at latest bound");
    check(!verify(p,authority,cert,r,binary,nonce,{1797030000,1797030000}),"empty time interval rejected");
    check(!verify(p,authority,cert,r,binary,nonce,{1797030001,1797030000}),"reversed time interval rejected");
    const auto short_cert=load(root+"short-cert"),short_policy=load(root+"short-cert-policy");
    check(verify(short_policy,authority,short_cert,r,binary,nonce,now),"VCEK covers whole interval");
    check(!verify(short_policy,authority,short_cert,r,binary,nonce,{1797029899,1797030001}),"VCEK not valid at earliest bound");
    check(!verify(short_policy,authority,short_cert,r,binary,nonce,{1797030000,1797030400}),"VCEK expires at latest bound");
    {
        Bytes wire{'R','X','C','S','N','R','0','1'};wire.insert(wire.end(),32,0x61);
        wire.insert(wire.end(),binary.begin(),binary.end());const auto report=load(root+"remote-quote");
        wire.insert(wire.end(),report.begin(),report.end());
        std::array<uint8_t,32> server_nonce{};server_nonce.fill(0x62);
        const Bytes seed(32,0x63);
        const auto approval=authorize_remote_request(p,authority,cert,seed,wire,server_nonce,now);
        const auto expected=load(root+"remote-approval");
        check(expected.size()==approval.size()&&std::equal(approval.begin(),approval.end(),expected.begin()),"authority receipt matches independent Ed25519 implementation");
        const auto reject=[&](const Bytes& packet,const std::array<uint8_t,32>& fresh,const roughtime::Interval& when){
            try{authorize_remote_request(p,authority,cert,seed,packet,fresh,when);return false;}catch(const std::runtime_error&){return true;}
        };
        auto next=server_nonce;next[0]^=1;
        check(reject(wire,next,now),"remote replay with another authority challenge refused");
        check(reject(wire,server_nonce,{1797030490,1797030500}),"authority refuses expired policy before signing");
        wire.back()^=1; // Signature tail may be reserved; change a signed report byte too.
        wire[72+16]^=1;
        check(reject(wire,server_nonce,now),"authority refuses modified hardware evidence");
    }
    check(!verify(p,authority,cert,not_debug,binary,nonce,now),"even signed debug-enabled guest rejected");
    check(!verify(p,authority,cert,wrong_tcb,binary,nonce,now),"even signed unexpected TCB rejected");
    check(!verify(p,authority,cert,load(root+"bad-launch"),binary,nonce,now),"older launch TCB refused even with valid signature");
    check(!verify(p,authority,cert,load(root+"no-mitigation"),binary,nonce,now),"missing signed mitigation flags refused");
    nonce[0]^=1;check(!verify(p,authority,cert,r,binary,nonce,now),"fresh challenge prevents replay");nonce[0]^=1;
    binary[0]^=1;check(!verify(p,authority,cert,r,binary,nonce,now),"wrong executable rejected");
    std::printf("PASS %u SNP policy and quote tests with synthetic certificates\n",n);return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
