#include "security.hpp"
#include "cpu_hardening.hpp"
#include "cifra.hpp"
#include "crypto_runtime.hpp"
#include "blake2/blake2.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <memory>
#include <mutex>
#include <openssl/evp.h>
#include <linux/keyctl.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace cifra {
namespace {
const char* PEPPER_NAME="rxc15:pepper";
const char* TRUST_NAME="rxc15:trust";
// User-only view/read/write/search/link/setattr. No possessor/group/other grants.
constexpr unsigned long KEY_PERMISSIONS=0x003f0000;
std::mutex state_mutex;
struct Lock {
    std::unique_lock<std::mutex> local{state_mutex};int fd=-1;
    Lock(){
        std::string path="/tmp/rxc15-state-"+std::to_string(getuid())+".lock";
        fd=::open(path.c_str(),O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600);struct stat st{};
        if(fd<0||fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=getuid()||
           (st.st_mode&0777)!=0600||st.st_nlink!=1){if(fd>=0)::close(fd);throw std::runtime_error("Lock de seguranca invalido");}
        while(flock(fd,LOCK_EX)){if(errno!=EINTR){::close(fd);throw std::runtime_error("Lock de seguranca indisponivel");}}
    }
    ~Lock(){::close(fd);}
};
long key_call(long command,unsigned long a=0,unsigned long b=0,unsigned long c=0,unsigned long d=0){
    return ::syscall(SYS_keyctl,command,a,b,c,d);
}
long lookup(const char* name){
    return key_call(KEYCTL_SEARCH,KEY_SPEC_USER_KEYRING,reinterpret_cast<unsigned long>("user"),reinterpret_cast<unsigned long>(name));
}
Bytes key_read(const char* name,size_t size){
    long id=lookup(name);if(id<0)throw std::runtime_error("Keyring nao provisionado ou inacessivel");
    std::array<char,256> description{};
    long n=key_call(KEYCTL_DESCRIBE,id,reinterpret_cast<unsigned long>(description.data()),description.size());
    // Confirm type, ownership and that no group/other/possessor can read it.
    unsigned uid=0,gid=0,perms=0;int used=0;
    if(n<=0||size_t(n)>description.size()||
       std::sscanf(description.data(),"user;%u;%u;%x;%n",&uid,&gid,&perms,&used)!=3||
       !used||uid!=getuid()||(perms&0xff00ffffu)!=0||
       std::string(description.data()+used)!=name)throw std::runtime_error("Permissoes de keyring inseguras");
    Bytes bytes(size);
    if(key_call(KEYCTL_READ,id,reinterpret_cast<unsigned long>(bytes.data()),size)!=long(size))
        throw std::runtime_error("Conteudo de keyring invalido");
    return bytes;
}
long create_key(const char* name,const uint8_t* p,size_t n){
    long id=::syscall(SYS_add_key,"user",name,p,n,KEY_SPEC_USER_KEYRING);
    if(id<0)throw std::runtime_error("Kernel nao permitiu criar chave; sem fallback");
    if(key_call(KEYCTL_SETPERM,id,KEY_PERMISSIONS)<0){key_call(KEYCTL_REVOKE,id);throw std::runtime_error("Falha ao restringir keyring");}
    return id;
}
void put(Bytes& b,uint64_t v,unsigned n){for(unsigned i=0;i<n;++i)b.push_back(uint8_t(v>>(8*i)));}
using PKey=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
using Md=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
PKey private_key(const uint8_t* seed){
    crypto::require();PKey k(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,seed,32),EVP_PKEY_free);
    if(!k)throw std::runtime_error("Ed25519 indisponivel");return k;
}
Bytes gate_input(const Envelope& e){
    const char d[]="RXC/GATE/v15";Bytes out(d,d+sizeof(d)-1);auto u=e.base();
    out.insert(out.end(),u.begin(),u.end()-32);return out;
}
std::array<uint8_t,64> pow_seed(const Envelope& e){
    auto u=e.base();std::array<uint8_t,64> result{};
    // Exclude nonce and gate tag from the seed. All policy bytes participate.
    if(blake2b(result.data(),result.size(),u.data(),u.size()-40,nullptr,0))throw std::runtime_error("PoW seed falhou");
    return result;
}
bool pow_nonce(const std::array<uint8_t,64>& seed,uint64_t nonce){
    const char d[]="RXC/POW/v15";std::array<uint8_t,sizeof(d)-1+64+8> input{};
    std::copy(d,d+sizeof(d)-1,input.begin());std::copy(seed.begin(),seed.end(),input.begin()+sizeof(d)-1);
    for(unsigned i=0;i<8;++i)input[input.size()-8+i]=uint8_t(nonce>>(8*i));
    std::array<uint8_t,32> hash{};
    if(blake2b(hash.data(),hash.size(),input.data(),input.size(),nullptr,0))throw std::runtime_error("PoW falhou");
    static_assert(POW_BITS==16,"Update PoW verifier");return (hash[0]|hash[1])==0;
}
}
Bytes Policy::body() const {
    if(!epoch||lanes<1||lanes>64||cache_lanes!=lanes)throw std::runtime_error("Falha de autenticacao");
    Bytes b{'R','X','C','P','O','L','1','5'};put(b,epoch,8);
    for(uint32_t x:{SCHEMA,SUITE,ARGON_VERSION,MEMORY_KIB,PASSES,lanes,
                   262144u,4u,cache_lanes,POW_BITS,1024u,0u})put(b,x,4);
    return b;
}
Bytes Policy::serialize()const{auto b=body();b.insert(b.end(),signature.begin(),signature.end());return b;}
Policy Policy::parse(const Bytes& bytes){
    if(bytes.size()!=POLICY_SIZE)throw std::runtime_error("Falha de autenticacao");
    auto word=[&](size_t at){uint32_t v=0;for(unsigned i=0;i<4;++i)v|=uint32_t(bytes[at+i])<<(8*i);return v;};
    Policy p;p.epoch=load64(bytes.data()+8);p.lanes=word(36);p.cache_lanes=word(48);auto b=p.body();
    if(!equal(b.data(),bytes.data(),b.size()))throw std::runtime_error("Falha de autenticacao");
    std::copy_n(bytes.data()+POLICY_BODY_SIZE,64,p.signature.begin());return p;
}
Authority authority_generate(){
    Authority a;rx_secure_random(a.secret.data(),a.secret.size());auto key=private_key(a.secret.data());
    size_t n=32;if(EVP_PKEY_get_raw_public_key(key.get(),a.pub.data(),&n)!=1||n!=32)throw std::runtime_error("Falha Ed25519");return a;
}
Policy sign_policy(uint64_t epoch,const rxsecure::Array<uint8_t,32>& seed,uint32_t lanes){
    Policy p;p.epoch=epoch;p.lanes=p.cache_lanes=lanes?lanes:rxargon::topology_lanes();auto b=p.body();auto key=private_key(seed.data());Md md(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    size_t n=64;
    if(!md||EVP_DigestSignInit(md.get(),nullptr,nullptr,nullptr,key.get())!=1||
       EVP_DigestSign(md.get(),p.signature.data(),&n,b.data(),b.size())!=1||n!=64)throw std::runtime_error("Assinatura de politica falhou");
    return p;
}
bool policy_signature(const Policy& p,const uint8_t* pub){
    crypto::require();auto bytes=p.body();
    PKey key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,nullptr,pub,32),EVP_PKEY_free);Md md(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if(!key||!md||EVP_DigestVerifyInit(md.get(),nullptr,nullptr,nullptr,key.get())!=1)throw std::runtime_error("Verificacao Ed25519 indisponivel");
    return EVP_DigestVerify(md.get(),p.signature.data(),p.signature.size(),bytes.data(),bytes.size())==1;
}
void provision(const rxsecure::Array<uint8_t,32>& pub,const Policy& p,const rxsecure::Array<uint8_t,32>& pepper){
    if(!policy_signature(p,pub.data()))throw std::runtime_error("Falha de autenticacao");
    Lock lock;
    for(const char* name:{PEPPER_NAME,TRUST_NAME}){
        long id=lookup(name);if(id>=0)throw std::runtime_error("Keyring ja provisionado; nao substituido");
        if(errno!=ENOKEY)throw std::runtime_error("Keyring bloqueado ou indisponivel");
    }
    Bytes trust(pub.begin(),pub.end());auto policy=p.serialize();trust.insert(trust.end(),policy.begin(),policy.end());
    long pepper_id=create_key(PEPPER_NAME,pepper.data(),pepper.size());
    try{create_key(TRUST_NAME,trust.data(),trust.size());}
    catch(...){key_call(KEYCTL_REVOKE,pepper_id);key_call(KEYCTL_UNLINK,pepper_id,KEY_SPEC_USER_KEYRING);throw;}
}
void advance_policy(const Policy& p){
    Lock lock;auto bytes=key_read(TRUST_NAME,32+POLICY_SIZE);
    Policy current=Policy::parse(Bytes(bytes.begin()+32,bytes.end()));
    if(p.epoch<=current.epoch||!policy_signature(p,bytes.data()))throw std::runtime_error("Falha de autenticacao");
    auto encoded=p.serialize();std::copy(encoded.begin(),encoded.end(),bytes.begin()+32);
    long id=lookup(TRUST_NAME);
    if(id<0||key_call(KEYCTL_UPDATE,id,reinterpret_cast<unsigned long>(bytes.data()),bytes.size())<0)
        throw std::runtime_error("Falha ao avancar epoca no kernel");
}
Access::Access(){
    Lock lock;auto trust=key_read(TRUST_NAME,32+POLICY_SIZE);
    policy_=Policy::parse(Bytes(trust.begin()+32,trust.end()));std::copy_n(trust.data(),32,authority_.begin());
    if(!policy_signature(policy_,authority_.data()))throw std::runtime_error("Falha de autenticacao");
    auto raw=key_read(PEPPER_NAME,32);pepper_.capture(raw.data(),raw.size());
}
void Access::validate(const Policy& p) const {
    // Re-read the external floor, so a long-lived caller cannot cache an old epoch.
    Lock lock;auto trust=key_read(TRUST_NAME,32+POLICY_SIZE);
    auto floor=Policy::parse(Bytes(trust.begin()+32,trust.end()));
    bool authority_ok=equal(authority_.data(),trust.data(),32);
    bool signed_ok=policy_signature(p,trust.data());
    bool floor_ok=policy_signature(floor,trust.data());
    if(!authority_ok||!signed_ok||!floor_ok||p.epoch<floor.epoch)throw std::runtime_error("Falha de autenticacao");
}
bool verify_pow(const Envelope& e){return pow_nonce(pow_seed(e),e.pow_nonce);}
void prepare_gate(Envelope& e,const Access& access){
    e.policy=access.policy();access.validate(e.policy);auto seed=pow_seed(e);
    for(e.pow_nonce=0;!pow_nonce(seed,e.pow_nonce);++e.pow_nonce)
        if(e.pow_nonce==UINT64_MAX)throw std::runtime_error("PoW esgotado");
    auto input=gate_input(e);auto mac=rxsecure::hmac_blake2b(access.pepper(),input.data(),input.size());
    std::copy_n(mac.data(),32,e.gate.begin());
}
void verify_gate(const Envelope& e,const Access& access){
    access.validate(e.policy);
    if(!verify_pow(e))throw std::runtime_error("Falha de autenticacao");
    auto input=gate_input(e);auto mac=rxsecure::hmac_blake2b(access.pepper(),input.data(),input.size());
    if(!equal(mac.data(),e.gate.data(),32))throw std::runtime_error("Falha de autenticacao");
}
}
