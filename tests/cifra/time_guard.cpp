#include "time_guard.hpp"
#include "roughtime.hpp"
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <stdexcept>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <thread>
#include <atomic>
#include <cstdlib>
#include <string>

using namespace cifra;
using namespace roughtime;
namespace {
std::atomic<unsigned> checks{0};
void expect(bool ok){++checks;if(!ok)throw std::runtime_error("unexpected test result");}
void rejects(const std::function<void()>& work){
    try{work();}catch(const std::runtime_error&){++checks;return;}
    throw std::runtime_error("invalid input accepted");
}
constexpr uint32_t tag(char a,char b,char c,char d=0){
    return uint32_t(a)|(uint32_t(b)<<8)|(uint32_t(c)<<16)|(uint32_t(d)<<24);
}
void put(Wire& out,uint64_t n,unsigned bytes=4){for(unsigned i=0;i<bytes;++i)out.push_back(uint8_t(n>>(8*i)));}
Wire num(uint64_t n,unsigned bytes=4){Wire b;put(b,n,bytes);return b;}
Wire message(const std::map<uint32_t,Wire>& fields){
    Wire out;put(out,fields.size());uint32_t off=0;bool first=true;
    for(const auto& part:fields){if(!first)put(out,off);first=false;off+=part.second.size();}
    for(const auto& part:fields)put(out,part.first);
    for(const auto& part:fields)out.insert(out.end(),part.second.begin(),part.second.end());
    return out;
}
Wire hash(const Wire& data){
    std::array<uint8_t,64> digest{};expect(SHA512(data.data(),data.size(),digest.data())!=nullptr);
    return Wire(digest.begin(),digest.begin()+32);
}
using Pkey=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
Pkey test_key(uint8_t value){
    Key seed{};seed.fill(value);Pkey p(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,seed.data(),seed.size()),EVP_PKEY_free);
    expect(bool(p));return p;
}
Key pub(EVP_PKEY* p){
    Key pub{};size_t n=pub.size();expect(EVP_PKEY_get_raw_public_key(p,pub.data(),&n)==1&&n==pub.size());return pub;
}
Wire sign(EVP_PKEY* p,const char* prefix,const Wire& data){
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    Wire stack(prefix,prefix+std::strlen(prefix)+1);stack.insert(stack.end(),data.begin(),data.end());
    Wire sig(64);size_t n=sig.size();
    expect(ctx&&EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,p)==1&&
        EVP_DigestSign(ctx.get(),sig.data(),&n,stack.data(),stack.size())==1&&n==sig.size());return sig;
}
Wire reply(EVP_PKEY* root,EVP_PKEY* server,const timeguard::Nonce& nonce,const Wire& request,
    uint32_t radius=5,uint64_t minimum=100,uint32_t index=1,bool wrong_signature=false){
    Wire leaf{0};leaf.insert(leaf.end(),request.begin(),request.end());leaf=hash(leaf);
    Wire sibling(32,0x42),merkle_input{1};merkle_input.insert(merkle_input.end(),sibling.begin(),sibling.end());
    merkle_input.insert(merkle_input.end(),leaf.begin(),leaf.end());
    const auto public_key=pub(server);
    const auto delegation=message({{tag('P','U','B','K'),Wire(public_key.begin(),public_key.end())},{tag('M','I','N','T'),num(minimum,8)},{tag('M','A','X','T'),num(1000,8)}});
    const auto cert=message({{tag('S','I','G'),sign(root,"Roughtime v1 delegation signature",delegation)},{tag('D','E','L','E'),delegation}});
    const auto srep=message({{tag('V','E','R'),num(1)},{tag('V','E','R','S'),num(1)},
        {tag('R','A','D','I'),num(radius)},{tag('M','I','D','P'),num(500,8)},{tag('R','O','O','T'),hash(merkle_input)}});
    auto sig=sign(server,"Roughtime v1 response signature",srep);
    if(wrong_signature)sig[0]^=1;
    const auto msg=message({{tag('C','E','R','T'),cert},{tag('S','R','E','P'),srep},
        {tag('S','I','G'),sig},{tag('N','O','N','C'),Wire(nonce.begin(),nonce.end())},
        {tag('T','Y','P','E'),num(1)},{tag('I','N','D','X'),num(index)},{tag('P','A','T','H'),sibling}});
    Wire datagram{'R','O','U','G','H','T','I','M'};put(datagram,msg.size());datagram.insert(datagram.end(),msg.begin(),msg.end());
    return datagram;
}
struct Endpoint {
    int fd=-1; Pkey root{nullptr,EVP_PKEY_free},online{nullptr,EVP_PKEY_free};
    std::thread worker;std::atomic<bool> passed{false};
    ~Endpoint(){if(worker.joinable())worker.join();if(fd>=0)close(fd);}
};
void udp_fixture(){
    Endpoint peers[3];
    for(unsigned i=0;i<3;++i){
        auto& p=peers[i];p.root=test_key(20+i);p.online=test_key(40+i);
        const auto pubkey=pub(p.root.get());
        p.fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);expect(p.fd>=0);
        sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(0x7f000001+i);
        timeval timeout{2,0};socklen_t len=sizeof(addr);
        expect(!setsockopt(p.fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)));
        expect(!bind(p.fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))&&
               !getsockname(p.fd,reinterpret_cast<sockaddr*>(&addr),&len));
        const std::string env="RXC_ROUGHTIME_"+std::to_string(i+1);
        auto config="127.0.0."+std::to_string(i+1)+","+std::to_string(ntohs(addr.sin_port))+",";
        for(const auto byte:pubkey){char hex[3];std::snprintf(hex,sizeof(hex),"%02x",byte);config+=hex;}
        expect(!setenv(env.c_str(),config.c_str(),1));
    }
    for(auto& p:peers){
        p.worker=std::thread([&p]{
            try{
                sockaddr_in client{};socklen_t size=sizeof(client);
                Wire packet(1036);
                if(recvfrom(p.fd,packet.data(),packet.size(),0,reinterpret_cast<sockaddr*>(&client),&size)!=1036)return;
                timeguard::Nonce nonce{};
                std::copy_n(packet.begin()+88,32,nonce.begin());
                const auto response=reply(p.root.get(),p.online.get(),nonce,packet);
                p.passed.store(sendto(p.fd,response.data(),response.size(),0,reinterpret_cast<sockaddr*>(&client),size)==ssize_t(response.size()));
            }catch(...){}
        });
    }
    const auto sample=fetch({});
    for(auto& p:peers){p.worker.join();expect(p.passed.load());}
    expect(sample.epoch.lower==495&&sample.epoch.upper>=507);
    expect(!setenv("RXC_ROUGHTIME_3",std::getenv("RXC_ROUGHTIME_1"),1));
    rejects([&]{fetch({});});
}

}
int main(int argc,char** argv){try{
    timeguard::Nonce x{};x.back()=2;
    const auto answer=timeguard::evaluate(x,argc>1?timeguard::Work:17);
    if(argc>1){
        expect(std::any_of(answer.begin(),answer.end(),[](uint8_t b){return b!=0;}));
        std::puts("PASS: production work factor and proof");return 0;
    }
    // Independent oracle consumes the answer in standard big endian.
    for(uint8_t b:answer)std::printf("%02x",b);
    std::puts("");
    rejects([&]{timeguard::evaluate({},17);});
    rejects([&]{timeguard::evaluate(x,0);});
    unsigned visited=0;rejects([&]{timeguard::evaluate(x,9999,[&]{if(++visited==2)throw std::runtime_error("cancel");});});expect(visited==2);
    auto authority=test_key(7),online=test_key(73);
    const auto key=pub(authority.get());const auto sent=request(key,x);
    expect(sent.size()==1036);
    const auto received=reply(authority.get(),online.get(),x,sent);
    auto view=[&](const Wire& r){return verify(key,x,sent,r.data(),r.size());};
    const auto interval=view(received);
    expect(interval.lower==495&&interval.upper==505);
    for(size_t n=0;n<received.size();++n)rejects([&]{verify(key,x,sent,received.data(),n);});
    auto altered=received;altered[17]^=0x80;rejects([&]{view(altered);});
    auto other=x;other[0]^=1;auto next=request(key,other);
    rejects([&]{verify(key,other,next,received.data(),received.size());});
    next.back()^=1;rejects([&]{verify(key,x,next,received.data(),received.size());});
    const auto wrong=pub(online.get());rejects([&]{verify(wrong,x,sent,received.data(),received.size());});
    auto invalid=reply(authority.get(),online.get(),x,sent,0);rejects([&]{view(invalid);});
    invalid=reply(authority.get(),online.get(),x,sent,5,501);rejects([&]{view(invalid);});
    invalid=reply(authority.get(),online.get(),x,sent,5,100,3);rejects([&]{view(invalid);});
    invalid=reply(authority.get(),online.get(),x,sent,5,100,1,true);rejects([&]{view(invalid);});
    const auto overlap=intersect(interval,{500,520});
    expect(overlap.lower==500&&overlap.upper==505);
    rejects([&]{intersect(interval,{505,520});});
    rejects([&]{advance({interval,100},99);});
    rejects([&]{advance({interval,100},32000000000ull);});
    const auto advanced=advance({interval,100},1000000100);
    expect(advanced.lower==495&&advanced.upper==508);
    udp_fixture();
    std::printf("PASS: %u time guard and RFC 10049 checks\n",unsigned(checks));return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL: %s after %u checks\n",e.what(),unsigned(checks));return 1;}}
