#include "snp_attestation.hpp"
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iterator>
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
    constexpr time_t now=1797030000;
    check(verify(p,authority,cert,r,binary,nonce,now),"valid signed authority and synthetic AMD-format signature");
    auto a=authority;a[0]^=1;check(!verify(p,a,cert,r,binary,nonce,now),"wrong authorization signer");
    auto policy=p;policy[50]^=1;check(!verify(policy,authority,cert,r,binary,nonce,now),"policy tampering detected");
    auto c=cert;c.back()^=1;check(!verify(p,authority,c,r,binary,nonce,now),"certificate pin enforced");
    auto q=r;q[672]^=1;check(!verify(p,authority,cert,q,binary,nonce,now),"quote signature tampering detected");
    check(!verify(p,authority,cert,r,binary,nonce,now+2000),"expired policy rejected");
    check(!verify(p,authority,cert,not_debug,binary,nonce,now),"even signed debug-enabled guest rejected");
    check(!verify(p,authority,cert,wrong_tcb,binary,nonce,now),"even signed unexpected TCB rejected");
    check(!verify(p,authority,cert,load(root+"bad-launch"),binary,nonce,now),"older launch TCB refused even with valid signature");
    check(!verify(p,authority,cert,load(root+"no-mitigation"),binary,nonce,now),"missing signed mitigation flags refused");
    nonce[0]^=1;check(!verify(p,authority,cert,r,binary,nonce,now),"fresh challenge prevents replay");nonce[0]^=1;
    binary[0]^=1;check(!verify(p,authority,cert,r,binary,nonce,now),"wrong executable rejected");
    std::printf("PASS %u SNP policy and quote tests with synthetic certificates\n",n);return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
