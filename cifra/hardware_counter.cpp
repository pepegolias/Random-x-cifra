#include "hardware_counter.hpp"
#include "aead.hpp"
#include "crypto_runtime.hpp"
#include "time_guard.hpp"
#include <openssl/sha.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <fcntl.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace cifra { namespace tpm { namespace {
void require(bool ok) { if(!ok) throw std::runtime_error("TPM: contador indisponivel, nao provisionado ou resposta invalida"); }
void put16(Packet& p,uint16_t x){p.push_back(x>>8);p.push_back(x);}
void put32(Packet& p,uint32_t x){for(int i=3;i>=0;--i)p.push_back(x>>(8*i));}
uint64_t get(const Packet& p,size_t pos,size_t n){require(n<=8&&pos<=p.size()&&n<=p.size()-pos);uint64_t x=0;for(size_t i=0;i<n;++i)x=(x<<8)|p[pos+i];return x;}
Packet command(uint32_t code,uint32_t index,bool auth){
    Packet p;put16(p,auth?0x8002:0x8001);put32(p,0);put32(p,code);
    put32(p,index);
    if(auth){put32(p,index);put32(p,9);put32(p,0x40000009);put16(p,0);p.push_back(0);put16(p,0);}
    return p;
}
Packet exchange(Transport& io,Packet p,bool auth){
    uint32_t size=p.size();for(int i=0;i<4;++i)p[2+i]=uint8_t(size>>(24-8*i));
    Packet r=io.exchange(p);
    require(r.size()>=10&&r.size()<=4096&&get(r,2,4)==r.size()&&get(r,6,4)==0);
    require(get(r,0,2)==(auth?0x8002:0x8001));
    if(!auth)return Packet(r.begin()+10,r.end());
    uint32_t n=get(r,10,4);require(n<=4096&&r.size()==size_t(19)+n);
    // Password-session response has empty nonce/HMAC and continueSession set.
    require(get(r,14+n,2)==0&&r[16+n]==1&&get(r,17+n,2)==0);
    return Packet(r.begin()+14,r.begin()+14+n);
}
void verify_public(Transport& io,const Config& c){
    Packet r=exchange(io,command(0x169,c.index,false),false);
    size_t n=get(r,0,2);require(n>=14&&n<=1024&&r.size()==2+n+2+34);
    require(get(r,2,4)==c.index&&get(r,6,2)==0x000b);
    uint32_t a=get(r,8,4);
    // COUNTER, AUTHWRITE, AUTHREAD, WRITTEN; reject ORDERLY (RAM-backed).
    require((a&0xf0)==0x10&&(a&0x00040004)==0x00040004&&(a&0x20000000)&&!(a&0x04000000));
    size_t policy=get(r,12,2);require(n==14+policy&&get(r,14+policy,2)==8);
    require(get(r,2+n,2)==34);
    require(std::equal(c.name.begin(),c.name.end(),r.begin()+4+n));
    std::array<uint8_t,34> computed{};computed[1]=0x0b;
    require(SHA256(r.data()+2,n,computed.data()+2)!=nullptr);
    require(computed==c.name);
}
uint64_t read_counter(Transport& io,const Config& c){
    Packet p=command(0x14e,c.index,true);put16(p,8);put16(p,0);
    Packet r=exchange(io,p,true);require(r.size()==10&&get(r,0,2)==8);return get(r,2,8);
}
int nibble(char c){if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;}
class Device final:public Transport {
    int fd=-1;
    std::chrono::steady_clock::time_point deadline;
public:
    Device():deadline(std::chrono::steady_clock::now()+std::chrono::seconds(5)){
        fd=open("/dev/tpmrm0",O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        if(fd<0&&errno==ENOENT)fd=open("/dev/tpm0",O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        require(fd>=0);
        struct stat st{};
        if(fstat(fd,&st)||!S_ISCHR(st.st_mode)||flock(fd,LOCK_EX|LOCK_NB)){
            close(fd);fd=-1;require(false);
        }
    }
    ~Device(){if(fd>=0)close(fd);}
    Packet exchange(const Packet& p) override {
        require(std::chrono::steady_clock::now()<deadline);
        // Never retry an ambiguous increment: it may have already committed.
        ssize_t n=write(fd,p.data(),p.size());require(n==ssize_t(p.size()));
        for(;;){
            auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();
            require(ms>0);pollfd f{fd,POLLIN,0};int rc=poll(&f,1,int(ms));
            if(rc<0&&errno==EINTR)continue;
            require(rc>0&&(f.revents&POLLIN)&&!(f.revents&(POLLERR|POLLHUP|POLLNVAL)));
            Packet r(4096);n=read(fd,r.data(),r.size());
            if(n<0&&(errno==EAGAIN||errno==EINTR))continue;
            require(n>0);r.resize(n);return r;
        }
    }
};
}
Config parse_config(const char* index,const char* name){
    require(index&&name&&std::strlen(index)==10&&index[0]=='0'&&(index[1]=='x'||index[1]=='X')&&std::strlen(name)==68);
    Config c{};
    for(size_t i=2;i<10;++i){int x=nibble(index[i]);require(x>=0);c.index=(c.index<<4)|x;}
    require((c.index>>24)==1);
    for(size_t i=0;i<34;++i){int a=nibble(name[2*i]),b=nibble(name[2*i+1]);require(a>=0&&b>=0);c.name[i]=uint8_t(a*16+b);}
    require(c.name[0]==0&&c.name[1]==0x0b);return c;
}
namespace {
uint64_t increment_expected(Transport& io,const Config& c,const uint64_t* expected){
    verify_public(io,c);const uint64_t before=read_counter(io,c);
    if(expected&&before!=*expected)
        throw std::runtime_error("TPM: estado persistente diverge do contador; nao reinicie");
    require(before!=std::numeric_limits<uint64_t>::max());
    require(exchange(io,command(0x134,c.index,true),true).empty());
    const uint64_t after=read_counter(io,c);require(after==before+1);
    verify_public(io,c);return after;
}
struct Fd {
    int value;
    explicit Fd(int fd):value(fd){require(fd>=0);}
    ~Fd(){close(value);}
    Fd(const Fd&)=delete;Fd& operator=(const Fd&)=delete;
};
constexpr char ledger_magic[]="RXTPM013";
constexpr size_t prefix_bytes=8+34, max_ledger=64*1024*1024;
void private_lock(const Fd& fd,struct stat& st){
    require(!fstat(fd.value,&st)&&S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&
            !(st.st_mode&077)&&st.st_nlink==1&& !flock(fd.value,LOCK_EX|LOCK_NB));
    require(!fstat(fd.value,&st));
}
void transfer(int fd,uint8_t* buffer,size_t size,off_t at,bool writing){
    size_t done=0;
    while(done<size){
        const auto n=writing?pwrite(fd,buffer+done,size-done,at+off_t(done)):
                             pread(fd,buffer+done,size-done,at+off_t(done));
        if(n<0&&errno==EINTR)continue;
        require(n>0);done+=size_t(n);
    }
}
std::array<uint8_t,8> serialize_counter(uint64_t v){
    std::array<uint8_t,8> bytes{};
    for(unsigned i=0;i<bytes.size();++i)bytes[i]=uint8_t(v>>(56-i*8));
    return bytes;
}
void require_path(const char* path) {
    if(!path||path[0]!='/'||!path[1])
        throw std::runtime_error("TPM: configure RXC_TPM_COUNTER_STATE e cadastre o estado");
}
}
uint64_t increment_checked(Transport& io,const Config& c){return increment_expected(io,c,nullptr);}
void initialize_counter_state(Transport& io,const Config& c,const char* path){
    require_path(path);
    const std::string full(path);
    const auto parent=full.substr(0,full.rfind('/')?full.rfind('/'):1);
    Fd dir(open(parent.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    Fd f(open(path,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600));
    struct stat st{};private_lock(f,st);
    verify_public(io,c);
    auto tail=serialize_counter(read_counter(io,c));
    std::array<uint8_t,prefix_bytes> header{};
    std::copy_n(ledger_magic,8,header.begin());
    std::copy(c.name.begin(),c.name.end(),header.begin()+8);
    transfer(f.value,header.data(),header.size(),0,true);
    transfer(f.value,tail.data(),tail.size(),header.size(),true);
    require(!fsync(f.value)&&!fsync(dir.value));
}
Counter reserve_counter(Transport& io,const Config& c,const char* path){
    require_path(path);
    Fd f(open(path,O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
    struct stat st{};private_lock(f,st);
    require(st.st_size>=off_t(prefix_bytes+8)&&st.st_size<=off_t(max_ledger-8)&&
            (st.st_size-off_t(prefix_bytes))%8==0);
    std::array<uint8_t,prefix_bytes> header{};
    transfer(f.value,header.data(),header.size(),0,false);
    require(!memcmp(header.data(),ledger_magic,8)&&std::equal(c.name.begin(),c.name.end(),header.begin()+8));
    std::array<uint8_t,8> tail{};
    transfer(f.value,tail.data(),tail.size(),st.st_size-8,false);
    uint64_t expected=0;for(auto b:tail)expected=(expected<<8)|b;
    const uint64_t current=increment_expected(io,c,&expected);
    auto encoded=serialize_counter(current);
    transfer(f.value,encoded.data(),encoded.size(),st.st_size,true);
    require(!fsync(f.value));
    return {c.name,current};
}
Counter next_hardware_counter(){
    Config c=parse_config(std::getenv("RXC_TPM_NV_INDEX"),std::getenv("RXC_TPM_NV_NAME"));
    Device io;return reserve_counter(io,c,std::getenv("RXC_TPM_COUNTER_STATE"));
}
void enroll_counter_state(){
    Config c=parse_config(std::getenv("RXC_TPM_NV_INDEX"),std::getenv("RXC_TPM_NV_NAME"));
    Device io;initialize_counter_state(io,c,std::getenv("RXC_TPM_COUNTER_STATE"));
}
namespace {
constexpr char guarded_magic[]="RXTPM031";
constexpr size_t guarded_record=12+8+16;
Bytes guarded_aad(const Config& c,off_t at){
    Bytes ad(guarded_magic,guarded_magic+8);
    ad.insert(ad.end(),c.name.begin(),c.name.end());
    const auto where=serialize_counter(uint64_t(at));
    ad.insert(ad.end(),where.begin(),where.end());return ad;
}
void guarded_metadata(const Config& c,const Fd& f,const char* magic){
    std::array<uint8_t,prefix_bytes> header{};
    transfer(f.value,header.data(),header.size(),0,false);
    require(!memcmp(header.data(),magic,8)&&std::equal(c.name.begin(),c.name.end(),header.begin()+8));
}
rxsecure::Split ledger_key(const rxsecure::Split& pepper){
    crypto::require();
    const char domain[]="RXC/TPM/TIME-LEDGER/31";
    auto digest=rxsecure::hmac_blake2b(pepper,reinterpret_cast<const uint8_t*>(domain),sizeof(domain));
    rxsecure::Split key(32);key.capture(digest.data(),32);return key;
}
std::array<uint8_t,guarded_record> encrypt_counter(const Config& c,off_t at,uint64_t value,const rxsecure::Split& key){
    const auto random=timeguard::fresh_nonce();
    Hash nonce{};std::copy_n(random.begin(),12,nonce.begin());
    Bytes data(8);store64(data.data(),value);
    AeadTag tag{};
    const auto cipher=aead_seal(key,nonce,guarded_aad(c,at),data,tag);
    require(cipher.size()==8);
    std::array<uint8_t,guarded_record> out{};
    std::copy_n(nonce.begin(),12,out.begin());
    std::copy(cipher.begin(),cipher.end(),out.begin()+12);
    std::copy(tag.begin(),tag.end(),out.begin()+20);return out;
}
uint64_t decrypt_counter(const Config& c,const Fd& f,off_t at,const rxsecure::Split& key){
    std::array<uint8_t,guarded_record> wire{};
    transfer(f.value,wire.data(),wire.size(),at,false);
    Hash nonce{};std::copy_n(wire.begin(),12,nonce.begin());
    const Bytes cipher(wire.begin()+12,wire.begin()+20);
    AeadTag tag{};std::copy_n(wire.begin()+20,tag.size(),tag.begin());
    Bytes plain;
    require(aead_open(key,nonce,guarded_aad(c,at),cipher,tag,plain)&&plain.size()==8);
    return load64(plain.data());
}
}
void initialize_protected_counter(Transport& io,const Config& c,const char* path,const rxsecure::Split& pepper,const char* previous){
    require_path(path);const auto key=ledger_key(pepper);
    verify_public(io,c);
    // Read the old witness under a separate lock; never alter or replace it.
    std::unique_ptr<Fd> old;uint64_t expected=0;
    if(previous){
        require_path(previous);
        old.reset(new Fd(open(previous,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK)));
        struct stat before{};private_lock(*old,before);
        require(before.st_size>=off_t(prefix_bytes+8)&&before.st_size<=off_t(max_ledger)&&
                (before.st_size-off_t(prefix_bytes))%8==0);
        guarded_metadata(c,*old,ledger_magic);
        std::array<uint8_t,8> tail{};
        transfer(old->value,tail.data(),tail.size(),before.st_size-8,false);
        for(auto b:tail)expected=(expected<<8)|b;
    }
    const auto current=read_counter(io,c);
    require(!previous||current==expected);
    auto record=encrypt_counter(c,prefix_bytes,current,key);
    const std::string full(path);
    const auto parent=full.substr(0,full.rfind('/')?full.rfind('/'):1);
    Fd dir(open(parent.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    Fd f(open(path,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600));
    struct stat st{};private_lock(f,st);
    std::array<uint8_t,prefix_bytes> header{};
    std::copy_n(guarded_magic,8,header.begin());std::copy(c.name.begin(),c.name.end(),header.begin()+8);
    transfer(f.value,header.data(),header.size(),0,true);
    transfer(f.value,record.data(),record.size(),header.size(),true);
    require(!fsync(f.value)&&!fsync(dir.value));
}
Counter reserve_protected_counter(Transport& io,const Config& c,const char* path,const rxsecure::Split& pepper){
    require_path(path);const auto key=ledger_key(pepper);
    Fd f(open(path,O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
    struct stat st{};private_lock(f,st);
    require(st.st_size>=off_t(prefix_bytes+guarded_record)&&st.st_size<=off_t(max_ledger-guarded_record)&&
            (st.st_size-off_t(prefix_bytes))%guarded_record==0);
    guarded_metadata(c,f,guarded_magic);
    const auto expected=decrypt_counter(c,f,st.st_size-guarded_record,key);
    require(expected!=std::numeric_limits<uint64_t>::max());
    // Prepare cryptography before the irreversible NV increment.
    auto encoded=encrypt_counter(c,st.st_size,expected+1,key);
    const auto current=increment_expected(io,c,&expected);
    transfer(f.value,encoded.data(),encoded.size(),st.st_size,true);
    require(!fsync(f.value));
    return {c.name,current};
}
Counter next_protected_counter(const rxsecure::Split& pepper){
    const auto cfg=parse_config(std::getenv("RXC_TPM_NV_INDEX"),std::getenv("RXC_TPM_NV_NAME"));
    Device io;return reserve_protected_counter(io,cfg,std::getenv("RXC_TPM_COUNTER_STATE"),pepper);
}
void enroll_protected_counter(const rxsecure::Split& pepper,const char* previous){
    const auto cfg=parse_config(std::getenv("RXC_TPM_NV_INDEX"),std::getenv("RXC_TPM_NV_NAME"));
    Device io;initialize_protected_counter(io,cfg,std::getenv("RXC_TPM_COUNTER_STATE"),pepper,previous);
}
}}
