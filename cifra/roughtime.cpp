#include "roughtime.hpp"
#include "direct_syscalls.h"
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace cifra { namespace roughtime {
namespace {
constexpr size_t PacketBytes=1036;
constexpr uint64_t Second=1000000000ull, MaxUtc=253402300799ull;
const char Header[]="ROUGHTIM";
void require(bool ok){if(!ok)throw std::runtime_error("Roughtime: confianca, assinatura, intervalo ou transporte invalido");}
constexpr uint32_t tag(char a,char b,char c,char d=0){
    return uint32_t(a)|(uint32_t(b)<<8)|(uint32_t(c)<<16)|(uint32_t(d)<<24);
}
constexpr uint32_t VER=tag('V','E','R'),NONC=tag('N','O','N','C'),TYPE=tag('T','Y','P','E'),
 SRV=tag('S','R','V'),ZZZZ=tag('Z','Z','Z','Z'),SIG=tag('S','I','G'),CERT=tag('C','E','R','T'),
 DELE=tag('D','E','L','E'),PUBK=tag('P','U','B','K'),MINT=tag('M','I','N','T'),MAXT=tag('M','A','X','T'),
 SREP=tag('S','R','E','P'),INDX=tag('I','N','D','X'),PATH=tag('P','A','T','H'),ROOT=tag('R','O','O','T'),
 RADI=tag('R','A','D','I'),MIDP=tag('M','I','D','P'),VERS=tag('V','E','R','S');
struct View {
    const uint8_t* p;size_t n;
    uint64_t read(size_t pos,size_t count) const {
        require(count<=8&&pos<=n&&count<=n-pos);uint64_t result=0;
        for(unsigned i=0;i<count;++i)result|=uint64_t(p[pos+i])<<(8*i);
        return result;
    }
    uint64_t scalar(size_t count) const {require(n==count);return read(0,count);}
    View sub(size_t pos,size_t count) const {
        require(pos<=n&&count<=n-pos);return {p+pos,count};
    }
};
void put(Wire& out,uint32_t v){for(unsigned i=0;i<4;++i)out.push_back(uint8_t(v>>(8*i)));}
Wire u32(uint32_t v){Wire out;put(out,v);return out;}
using Fields=std::map<uint32_t,View>;
Fields parse(View input){
    require(input.n%4==0);
    const size_t count=input.read(0,4);
    require(count&&count<=32&&count<=input.n/8);
    const size_t head=count*8;
    size_t start=0;Fields fields;
    uint32_t prev=0;
    for(size_t i=0;i<count;++i){
        const uint32_t name=input.read(4*count+4*i,4);
        const size_t end=i+1<count?input.read(4*(i+1),4):input.n-head;
        require(name>prev&&end>=start&&end%4==0&&end<=input.n-head);
        fields.emplace(name,input.sub(head+start,end-start));prev=name;start=end;
    }
    return fields;
}
View need(const Fields& fields,uint32_t name){
    const auto i=fields.find(name);require(i!=fields.end());return i->second;
}
Key hash(const uint8_t* bytes,size_t size){
    std::array<uint8_t,64> digest{};
    require(SHA512(bytes,size,digest.data())!=nullptr);
    Key out{};std::copy_n(digest.begin(),out.size(),out.begin());return out;
}
void signature(View key,View sig,const char* context,View body){
    require(key.n==32&&sig.n==64);
    using Pkey=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
    using Md=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
    Pkey p(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,nullptr,key.p,key.n),EVP_PKEY_free);
    Md ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    Wire msg(context,context+std::strlen(context)+1);msg.insert(msg.end(),body.p,body.p+body.n);
    require(p&&ctx&&EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,p.get())==1&&
        EVP_DigestVerify(ctx.get(),sig.p,sig.n,msg.data(),msg.size())==1);
}
int hex(char c){
    if(c>='0'&&c<='9')return c-'0';
    if(c>='a'&&c<='f')return c-'a'+10;
    if(c>='A'&&c<='F')return c-'A'+10;
    return -1;
}
struct Peer {sockaddr_storage address{};socklen_t size=0; Key key{};};
Peer peer(const char* config){
    if(!config||std::strlen(config)>128)
        throw std::runtime_error("Tempo assinado requer RXC_ROUGHTIME_1/2/3 (IP,porta,chave Ed25519 hex)");
    std::string c(config);
    auto a=c.find(','),b=c.find(',',a==std::string::npos?a:a+1);
    require(a!=std::string::npos&&b!=std::string::npos&&c.size()-b-1==64&&b>a+1&&b-a<=6);
    const auto address=c.substr(0,a);unsigned port=0;
    for(size_t i=a+1;i<b;++i){require(c[i]>='0'&&c[i]<='9');port=10*port+unsigned(c[i]-'0');}
    require(port&&port<=65535);
    Peer out; sockaddr_in v4{};sockaddr_in6 v6{};
    if(inet_pton(AF_INET,address.c_str(),&v4.sin_addr)==1){
        v4.sin_family=AF_INET;v4.sin_port=htons(uint16_t(port));out.size=sizeof(v4);
        std::memcpy(&out.address,&v4,out.size);
    }else{
        require(inet_pton(AF_INET6,address.c_str(),&v6.sin6_addr)==1&&!IN6_IS_ADDR_V4MAPPED(&v6.sin6_addr));
        v6.sin6_family=AF_INET6;v6.sin6_port=htons(uint16_t(port));out.size=sizeof(v6);
        std::memcpy(&out.address,&v6,out.size);
    }
    for(size_t i=0;i<out.key.size();++i){
        int h=hex(c[b+1+i*2]),l=hex(c[b+2+i*2]);require(h>=0&&l>=0);out.key[i]=uint8_t(16*h+l);
    }
    require(out.key!=Key{});
    return out;
}
bool same_address(const Peer& a,const Peer& b){
    if(a.address.ss_family!=b.address.ss_family)return false;
    if(a.address.ss_family==AF_INET){
        sockaddr_in aa{},bb{};std::memcpy(&aa,&a.address,sizeof(aa));std::memcpy(&bb,&b.address,sizeof(bb));
        return aa.sin_addr.s_addr==bb.sin_addr.s_addr;
    }
    sockaddr_in6 aa{},bb{};std::memcpy(&aa,&a.address,sizeof(aa));std::memcpy(&bb,&b.address,sizeof(bb));
    return std::memcmp(&aa.sin6_addr,&bb.sin6_addr,sizeof(aa.sin6_addr))==0;
}
struct Socket {int value; ~Socket(){if(value>=0)close(value);}};
Sample query(const Peer& peer,const timeguard::Check& check){
    if(check)check();
    Socket fd{socket(peer.address.ss_family,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0)};
    require(fd.value>=0&&!connect(fd.value,reinterpret_cast<const sockaddr*>(&peer.address),peer.size));
    const auto nonce=timeguard::fresh_nonce();
    const auto wire=request(peer.key,nonce);
    const auto start=raw_tick();
    require(send(fd.value,wire.data(),wire.size(),0)==ssize_t(wire.size()));
    unsigned polls=0;
    for(;;){
        if(check)check();
        const auto now=raw_tick();require(now>=start&&now-start<Second&&polls++<100);
        pollfd p{fd.value,POLLIN,0};
        const int result=poll(&p,1,50);
        if(result<0&&errno==EINTR)continue;
        if(!result)continue;
        require(result==1&&p.revents==POLLIN);
        std::array<uint8_t,PacketBytes> data{};
        const auto n=recv(fd.value,data.data(),data.size(),MSG_TRUNC);
        if(n<0&&(errno==EAGAIN||errno==EINTR))continue;
        require(n>0&&size_t(n)<=data.size());
        const uint64_t finish=raw_tick();require(finish>=start&&finish-start<=Second);
        auto verified=verify(peer.key,nonce,wire,data.data(),size_t(n));
        // Allow round-trip and whole-second rounding. Do not use wall time.
        require(verified.upper<=MaxUtc-2);verified.upper+=2;
        return {verified,finish};
    }
}
}
Wire request(const Key& key,const timeguard::Nonce& nonce){
    std::array<uint8_t,33> id_material{};id_material[0]=0xff;
    std::copy(key.begin(),key.end(),id_material.begin()+1);
    const auto id=hash(id_material.data(),id_material.size());
    const std::map<uint32_t,Wire> fields{{VER,u32(1)},{SRV,Wire(id.begin(),id.end())},
        {NONC,Wire(nonce.begin(),nonce.end())},{TYPE,u32(0)},{ZZZZ,Wire(912)}};
    Wire wire(Header,Header+8);put(wire,1024);put(wire,fields.size());
    uint32_t off=0;for(const auto& field:fields){if(off)put(wire,off);off+=field.second.size();}
    for(const auto& field:fields)put(wire,field.first);
    for(const auto& field:fields)wire.insert(wire.end(),field.second.begin(),field.second.end());
    require(wire.size()==PacketBytes);
    return wire;
}
Interval verify(const Key& key,const timeguard::Nonce& nonce,const Wire& sent,const uint8_t* packet,size_t bytes){
    require(packet&&bytes>=12&&bytes<=PacketBytes&&sent.size()==PacketBytes&&!std::memcmp(packet,Header,8));
    const View wire{packet,bytes};require(wire.read(8,4)==bytes-12);
    const auto root=parse(wire.sub(12,bytes-12));
    require(need(root,TYPE).scalar(4)==1);
    auto observed=need(root,NONC);
    require(observed.n==nonce.size()&&std::equal(nonce.begin(),nonce.end(),observed.p));
    const auto signed_reply=need(root,SREP), cert_view=need(root,CERT);
    const auto cert=parse(cert_view);
    const auto delegation=need(cert,DELE);
    signature({key.data(),key.size()},need(cert,SIG),"Roughtime v1 delegation signature",delegation);
    const auto dele=parse(delegation);
    signature(need(dele,PUBK),need(root,SIG),"Roughtime v1 response signature",signed_reply);
    const auto srep=parse(signed_reply);
    require(need(srep,VER).scalar(4)==1);
    const auto versions=need(srep,VERS);
    require(versions.n&&versions.n%4==0&&versions.n<=128&&versions.read(0,4)==1);
    for(size_t i=4;i<versions.n;i+=4)require(versions.read(i,4)>versions.read(i-4,4));
    const auto midpoint=need(srep,MIDP).scalar(8),radius=need(srep,RADI).scalar(4);
    require(need(dele,MINT).scalar(8)<=midpoint&&midpoint<=need(dele,MAXT).scalar(8)&&
        radius&&radius<=60&&midpoint>=radius&&midpoint<=MaxUtc-radius);
    Wire leaf{0};leaf.insert(leaf.end(),sent.begin(),sent.end());
    auto node=hash(leaf.data(),leaf.size());
    auto path=need(root,PATH);uint32_t index=uint32_t(need(root,INDX).scalar(4));
    require(path.n%32==0&&path.n<=32*32);
    for(size_t i=0;i<path.n;i+=32){
        std::array<uint8_t,65> pair{};pair[0]=1;
        const bool right=index&1;index>>=1;
        std::copy_n(node.begin(),32,pair.begin()+(right?33:1));
        std::copy_n(path.p+i,32,pair.begin()+(right?1:33));
        node=hash(pair.data(),pair.size());
    }
    const auto expected=need(srep,ROOT);
    require(!index&&expected.n==node.size()&&std::equal(node.begin(),node.end(),expected.p));
    return {midpoint-radius,midpoint+radius};
}
Interval intersect(const Interval& a,const Interval& b){
    Interval out{std::max(a.lower,b.lower),std::min(a.upper,b.upper)};
    require(a.lower<a.upper&&b.lower<b.upper&&out.lower<out.upper);return out;
}
uint64_t raw_tick(){
    timespec ts{};
    require(!rx_direct_clock_gettime(CLOCK_MONOTONIC_RAW,&ts)&&ts.tv_sec>=0&&
        uint64_t(ts.tv_sec)<std::numeric_limits<uint64_t>::max()/Second&&ts.tv_nsec>=0&&ts.tv_nsec<long(Second));
    return uint64_t(ts.tv_sec)*Second+uint64_t(ts.tv_nsec);
}
Interval advance(const Sample& sample,uint64_t observed){
    require(observed>=sample.raw_ns&&observed-sample.raw_ns<=30*Second);
    const uint64_t allowance=(observed-sample.raw_ns)/Second+2;
    require(sample.epoch.lower<sample.epoch.upper&&sample.epoch.upper<=MaxUtc-allowance);
    return {sample.epoch.lower,sample.epoch.upper+allowance};
}
Sample fetch(const timeguard::Check& check){
    const std::array<Peer,3> peers{{peer(std::getenv("RXC_ROUGHTIME_1")),peer(std::getenv("RXC_ROUGHTIME_2")),peer(std::getenv("RXC_ROUGHTIME_3"))}};
    for(size_t i=0;i<peers.size();++i)for(size_t j=0;j<i;++j)
        require(peers[i].key!=peers[j].key&&!same_address(peers[i],peers[j]));
    std::array<Sample,3> samples{};
    for(size_t i=0;i<peers.size();++i)samples[i]=query(peers[i],check);
    const auto now=raw_tick();
    auto interval=advance(samples[0],now);
    for(size_t i=1;i<samples.size();++i)interval=intersect(interval,advance(samples[i],now));
    return {interval,now};
}
Interval current(const timeguard::Check& check){
    const auto sample=fetch(check);
    if(check)check();
    return advance(sample,raw_tick());
}
}}
