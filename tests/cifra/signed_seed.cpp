// Signed seed regression: real OpenSSL Ed25519 over a local socketpair;
// test keys and data only.
#include "signed_seed.hpp"
#include "crypto_runtime.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <openssl/evp.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace {
using namespace cifra::signed_seed;
using Key = std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
using Response = std::array<uint8_t,RESPONSE_BYTES>;
int checks;
void check(bool ok,const char* label) {
    if (!ok) { std::fprintf(stderr,"FAIL %s\n",label); std::exit(1); }
    ++checks;
}
Key signer(uint8_t byte,PublicKey& pub) {
    std::array<uint8_t,32> fixture_key{};
    fixture_key.fill(byte);
    Key key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,
                                        fixture_key.data(),fixture_key.size()),EVP_PKEY_free);
    auto size=pub.size();
    check(key && EVP_PKEY_get_raw_public_key(key.get(),pub.data(),&size)==1 &&
          size==pub.size(),"synthetic key");
    return key;
}
Response reply(EVP_PKEY* key,const Generation& vm,const Challenge& nonce,uint8_t seed=0x42) {
    Response r{};
    std::memcpy(r.data(),"RXSRSP01",8);
    std::copy(vm.begin(),vm.end(),r.data()+8);
    std::copy(nonce.begin(),nonce.end(),r.data()+24);
    std::fill_n(r.data()+56,32,seed);
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    std::size_t len=64;
    check(ctx && EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,key)==1 &&
          EVP_DigestSign(ctx.get(),r.data()+88,&len,r.data(),SIGNED_BYTES)==1 &&
          len==64,"synthetic signature");
    return r;
}
void round(const PublicKey& key,const Generation& vm,const Challenge& nonce,
           const Response& bytes,int length,bool accepted,const char* label) {
    int fd[2];
    check(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,fd)==0,"socketpair");
    std::array<uint8_t,REQUEST_BYTES> request{};
    bool got_request=false;
    std::thread host([&] {
        std::size_t used=0;
        while(used<request.size()){
            const auto n=recv(fd[1],request.data()+used,request.size()-used,0);
            if(n<=0)break;
            used+=static_cast<std::size_t>(n);
        }
        got_request=used==request.size();
        if(length<0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        } else {
            for (int i=0;i<std::min(length,int(bytes.size()));++i)
                if(send(fd[1],bytes.data()+i,1,MSG_NOSIGNAL)!=1)break;
            if (length>int(bytes.size())) send(fd[1],"x",1,MSG_NOSIGNAL);
        }
        close(fd[1]);
    });
    Seed seed{};
    seed.fill(0xa5);
    bool passed=false;
    try {
        exchange(fd[0],key,vm,nonce,seed,std::chrono::milliseconds(length < 0 ? 100 : 1500));
        passed=true;
    } catch (const std::runtime_error&) {}
    close(fd[0]);
    host.join();
    check(got_request&&!std::memcmp(request.data(),"RXSREQ01",8) &&
          std::equal(vm.begin(),vm.end(),request.data()+8) &&
          std::equal(nonce.begin(),nonce.end(),request.data()+24),
          "request contains only the domain, generation and challenge");
    check(passed==accepted && std::all_of(seed.begin(),seed.end(),
          [=](uint8_t b){return b==(accepted?0x42:0xa5);}),label);
}
}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t) { return 0; }
extern "C" int __wrap_rx_direct_mlockall(int) { return 0; }
int main(int argc,char** argv) {
    cifra::crypto::require();
    PublicKey pub{},other{};
    auto key=signer(0x31,pub), unused=signer(0x32,other);
    Generation vm{}; vm.fill(0x23);
    Challenge nonce{}; nonce.fill(0x57);
    if (argc==2) {
        // Interoperability mode: let the real host-side tool answer over this
        // inherited socket. This executable is never installed or shipped.
        char* end=nullptr;
        const long fd=std::strtol(argv[1],&end,10);
        if(!end || *end || fd<0 || fd>INT32_MAX) return 3;
        Seed seed{};
        try {
            exchange(static_cast<int>(fd),pub,vm,nonce,seed,std::chrono::milliseconds(1500));
        } catch(const std::runtime_error&) {
            return 2;
        }
        check(std::any_of(seed.begin(),seed.end(),[](uint8_t b){return b!=0;}),
              "host tool supplied a verified seed");
        return 0;
    }

    auto response=reply(key.get(),vm,nonce);
    round(pub,vm,nonce,response,152,true,"valid authored seed");
    round(other,vm,nonce,response,152,false,"wrong public key is refused");
    auto next=nonce; next[0]^=1;
    round(pub,vm,next,response,152,false,"replay with a different request is refused");
    auto resumed=vm; resumed[0]^=1;
    round(pub,resumed,nonce,response,152,false,"old generation response is refused");
    auto bad=response; bad[56]^=1;
    round(pub,vm,nonce,bad,152,false,"signed seed mutation is refused");
    bad=response; bad[151]^=1;
    round(pub,vm,nonce,bad,152,false,"signature mutation is refused");
    bad=response; bad[0]^=1;
    round(pub,vm,nonce,bad,152,false,"wrong response domain is refused");
    round(pub,vm,nonce,response,151,false,"truncated frame is refused");
    round(pub,vm,nonce,response,153,false,"extra bytes are refused");
    round(pub,vm,nonce,response,-1,false,"timeout is refused");
    round(pub,vm,nonce,reply(key.get(),vm,nonce,0),152,false,"reserved seed is refused");
    std::printf("PASS %d checks: real Ed25519 with local fixtures\n",checks);
}
