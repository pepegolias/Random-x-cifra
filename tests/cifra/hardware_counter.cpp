// Protocol fixtures only: no hardware claims and no production bypass.
#include "hardware_counter.hpp"
#include "crypto_runtime.hpp"
#include "secure_memory.hpp"
#include "split_crypto.hpp"
#include <fcntl.h>
#include <openssl/sha.h>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
using namespace cifra::tpm;
static unsigned checks=0;
static void check(bool b){++checks;if(!b)throw std::runtime_error("test failed");}
static void reject(const std::function<void()>& f){bool failed=false;try{f();}catch(const std::exception&){failed=true;}check(failed);}
static Packet hex(const char* s){Packet p;while(*s){char b[3]={s[0],s[1],0};p.push_back(std::strtoul(b,nullptr,16));s+=2;}return p;}
static void be(Packet& p,uint64_t v,unsigned n){for(int i=int(n)-1;i>=0;--i)p.push_back(v>>(i*8));}
static Packet response(const Packet& p,bool session){Packet r;be(r,session?0x8002:0x8001,2);be(r,10+p.size()+(session?9:0),4);be(r,0,4);if(session)be(r,p.size(),4);r.insert(r.end(),p.begin(),p.end());if(session){auto a=hex("0000010000");r.insert(r.end(),a.begin(),a.end());}return r;}
static Packet value(uint64_t v){Packet p;be(p,8,2);be(p,v,8);return response(p,true);}
static Packet public_reply(Config& c,uint32_t attrs=0x20040014){
    Packet pub;be(pub,c.index,4);be(pub,0xb,2);be(pub,attrs,4);be(pub,0,2);be(pub,8,2);
    c.name[0]=0;c.name[1]=0xb;SHA256(pub.data(),pub.size(),c.name.data()+2);
    Packet p;be(p,pub.size(),2);p.insert(p.end(),pub.begin(),pub.end());be(p,34,2);p.insert(p.end(),c.name.begin(),c.name.end());return response(p,false);
}
struct Script:Transport {
    unsigned step=0;std::vector<Packet> replies;
    Packet exchange(const Packet& command)override{
        const char* expected[]={"80010000000e0000016901500016","8002000000230000014e01500016015000160000000940000009000000000000080000","80020000001f00000134015000160150001600000009400000090000000000","8002000000230000014e01500016015000160000000940000009000000000000080000","80010000000e0000016901500016"};
        if(step>=replies.size()||step>=5||command!=hex(expected[step]))throw std::runtime_error("unexpected command");
        return replies[step++];
    }
};
static Script fixture(Config& c,uint64_t before=41,uint64_t after=42){Script s;auto pub=public_reply(c);s.replies={pub,value(before),response({},true),value(after),pub};return s;}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
int main(){try{
    cifra::crypto::require();
    Config c{};c.index=0x01500016;Script s=fixture(c);check(increment_checked(s,c)==42&&s.step==5);
    // Every truncated response and extra trailing byte must fail closed.
    auto original=fixture(c);
    for(size_t step=0;step<5;++step){
        for(size_t n=0;n<original.replies[step].size();++n){auto broken=original;broken.replies[step].resize(n);reject([&](){increment_checked(broken,c);});}
        auto broken=original;broken.replies[step].push_back(0);reject([&](){increment_checked(broken,c);});
    }
    for(auto attrs:{0x20040004u,0x24040014u,0x00040014u,0x20040010u,0x20000014u}){
        Config bad=c;Script broken=original;broken.replies[0]=public_reply(bad,attrs);reject([&](){increment_checked(broken,bad);});
    }
    {auto broken=original;Config wrong=c;wrong.name[3]^=1;reject([&](){increment_checked(broken,wrong);});}
    {auto broken=original;broken.replies[0][12]^=1;reject([&](){increment_checked(broken,c);});}
    {auto broken=original;broken.replies[0][18]^=2;reject([&](){increment_checked(broken,c);});}
    for(uint64_t after:{uint64_t(41),uint64_t(40),uint64_t(43)}){auto broken=fixture(c,41,after);reject([&](){increment_checked(broken,c);});}
    {auto broken=fixture(c,std::numeric_limits<uint64_t>::max(),0);reject([&](){increment_checked(broken,c);});check(broken.step==2);}
    {auto broken=original;broken.replies[2][9]=1;reject([&](){increment_checked(broken,c);});check(broken.step==3);}
    {auto broken=original;broken.replies[2][16]=0;reject([&](){increment_checked(broken,c);});}
    {auto broken=original;broken.replies[4].back()^=1;reject([&](){increment_checked(broken,c);});}
    char name[69];for(size_t i=0;i<34;++i)std::snprintf(name+2*i,3,"%02x",c.name[i]);
    check(parse_config("0x01500016",name).name==c.name);
    for(const char* index:{"1","0x0150001g","0x81500016","0x015000160","-01500016"})reject([&](){parse_config(index,name);});
    reject([&](){parse_config(nullptr,name);});reject([&](){parse_config("0x01500016","000b");});
    {
        char tmp[]="/tmp/rx-tpm-ledger-XXXXXX";check(mkdtemp(tmp)!=nullptr);
        const std::string path=std::string(tmp)+"/counter";
        auto absent=fixture(c);reject([&](){reserve_counter(absent,c,path.c_str());});check(absent.step==0);
        auto enroll=fixture(c);initialize_counter_state(enroll,c,path.c_str());check(enroll.step==2);
        auto duplicate=fixture(c);reject([&](){initialize_counter_state(duplicate,c,path.c_str());});check(duplicate.step==0);
        auto first=fixture(c);check(reserve_counter(first,c,path.c_str()).value==42&&first.step==5);
        auto next=fixture(c,42,43);check(reserve_counter(next,c,path.c_str()).value==43);
        auto rewound_tpm=fixture(c,42,43);reject([&](){reserve_counter(rewound_tpm,c,path.c_str());});
        check(rewound_tpm.step==2);
        check(truncate(path.c_str(),42+16)==0);
        auto rewound_disk=fixture(c,43,44);reject([&](){reserve_counter(rewound_disk,c,path.c_str());});
        check(rewound_disk.step==2);
        check(truncate(path.c_str(),42+15)==0);
        auto torn=fixture(c,43,44);reject([&](){reserve_counter(torn,c,path.c_str());});check(torn.step==0);
        check(unlink(path.c_str())==0&&rmdir(tmp)==0);
    }
    {
        char tmp[]="/tmp/rx-tpm-guarded-XXXXXX";check(mkdtemp(tmp)!=nullptr);
        const std::string old=std::string(tmp)+"/old",path=std::string(tmp)+"/new";
        auto legacy=fixture(c);initialize_counter_state(legacy,c,old.c_str());
        rxsecure::Array<uint8_t,32> data{};data.fill(6);
        rxsecure::Split pepper(32);pepper.capture(data.data(),data.size());
        auto wrong_legacy=fixture(c,40,41);
        reject([&]{initialize_protected_counter(wrong_legacy,c,path.c_str(),pepper,old.c_str());});
        check(wrong_legacy.step==2&&access(path.c_str(),F_OK)!=0);
        auto enroll=fixture(c);
        initialize_protected_counter(enroll,c,path.c_str(),pepper,old.c_str());check(enroll.step==2);
        struct stat before{};check(!stat(path.c_str(),&before)&&before.st_size==78&&(before.st_mode&077)==0);
        auto first=fixture(c);check(reserve_protected_counter(first,c,path.c_str(),pepper).value==42&&first.step==5);
        auto wrong=fixture(c,42,43);data[0]^=1;
        rxsecure::Split wrong_key(32);wrong_key.capture(data.data(),data.size());
        reject([&]{reserve_protected_counter(wrong,c,path.c_str(),wrong_key);});check(wrong.step==0);
        int fd=open(path.c_str(),O_RDWR|O_CLOEXEC);check(fd>=0);
        uint8_t tag{};check(pread(fd,&tag,1,113)==1);
        uint8_t bad=tag^1;check(pwrite(fd,&bad,1,113)==1);
        auto tamper=fixture(c,42,43);
        reject([&]{reserve_protected_counter(tamper,c,path.c_str(),pepper);});check(tamper.step==0);
        check(pwrite(fd,&tag,1,113)==1&&!close(fd));
        auto rewind=fixture(c,41,42);
        reject([&]{reserve_protected_counter(rewind,c,path.c_str(),pepper);});check(rewind.step==2);
        check(truncate(path.c_str(),78)==0);
        auto snapshot=fixture(c,42,43);
        reject([&]{reserve_protected_counter(snapshot,c,path.c_str(),pepper);});check(snapshot.step==2);
        check(unlink(path.c_str())==0&&unlink(old.c_str())==0&&rmdir(tmp)==0);
    }
    unsetenv("RXC_TPM_NV_INDEX");unsetenv("RXC_TPM_NV_NAME");reject([](){next_hardware_counter();});
    std::cout<<"PASS: "<<checks<<" protocol/configuration checks; synthetic TPM replies, no hardware validation\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL: "<<e.what()<<" after "<<checks<<" checks\n";return 1;}}
