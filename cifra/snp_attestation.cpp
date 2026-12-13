#include "snp_attestation.hpp"
#include "crypto_runtime.hpp"
#include "instance_entropy.hpp"
#include "rxc_debug_uapi.h"
#include <algorithm>
#include <chrono>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <limits>
#include <fcntl.h>
#include <linux/sev-guest.h>
#include <memory>
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <stdexcept>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace cifra { namespace snp {
namespace {
constexpr size_t SignedPolicy=144, SignedReport=672;
struct FD {
    int fd;
    explicit FD(int n):fd(n){if(n<0)throw std::runtime_error("Arquivo de qualificacao SNP/DR indisponivel");}
    ~FD(){::close(fd);}
    FD(const FD&)=delete;FD& operator=(const FD&)=delete;
};
using Key=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
using Md=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
using Cert=std::unique_ptr<X509,decltype(&X509_free)>;
using Sig=std::unique_ptr<ECDSA_SIG,decltype(&ECDSA_SIG_free)>;
using Num=std::unique_ptr<BIGNUM,decltype(&BN_free)>;
uint32_t word(const uint8_t* p){return uint32_t(p[0])|uint32_t(p[1])<<8|uint32_t(p[2])<<16|uint32_t(p[3])<<24;}
bool zeros(const uint8_t* p,size_t n){uint8_t b=0;while(n--)b|=*p++;return !b;}
bool digest(const EVP_MD* algo,const uint8_t* p,size_t n,uint8_t* out,unsigned size){
    unsigned actual=0;return EVP_Digest(p,n,out,&actual,algo,nullptr)==1&&actual==size;
}
bool signed_by(EVP_PKEY* key,const EVP_MD* md,const uint8_t* data,size_t size,const uint8_t* sig,size_t n){
    Md ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    return key&&ctx&&EVP_DigestVerifyInit(ctx.get(),nullptr,md,nullptr,key)==1&&
           EVP_DigestVerify(ctx.get(),sig,n,data,size)==1;
}
Bytes load(int parent,const char* name,size_t max,bool private_file=false){
    FD f(openat(parent,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
    struct stat s{};
    if(fstat(f.fd,&s)||s.st_uid!=(private_file?geteuid():0)||
       (private_file&&(s.st_mode&0077))||(s.st_mode&0022)||s.st_nlink!=1||!S_ISREG(s.st_mode)||
       s.st_size<=0||uint64_t(s.st_size)>max)
        throw std::runtime_error("Permissoes ou formato de qualificacao SNP invalidos");
    Bytes data(size_t(s.st_size));size_t at=0;
    while(at<data.size()){
        const auto r=read(f.fd,data.data()+at,data.size()-at);
        if(r<0&&errno==EINTR)continue;
        if(r<=0)throw std::runtime_error("Qualificacao SNP incompleta");
        at+=size_t(r);
    }
    uint8_t extra;ssize_t n;
    do{n=read(f.fd,&extra,1);}while(n<0&&errno==EINTR);
    if(n!=0)throw std::runtime_error("Qualificacao SNP mudou durante a leitura");
    return data;
}
Digest executable(){
    FD f(open("/proc/self/exe",O_RDONLY|O_CLOEXEC));
    Md ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if(!ctx||EVP_DigestInit_ex(ctx.get(),EVP_sha256(),nullptr)!=1)
        throw std::runtime_error("Digest do executavel SNP indisponivel");
    std::array<uint8_t,8192> block{};size_t total=0;
    for(;;){
        const auto n=read(f.fd,block.data(),block.size());
        if(n<0&&errno==EINTR)continue;
        if(n==0)break;
        if(n<0||(total+=size_t(n))>128*1024*1024||EVP_DigestUpdate(ctx.get(),block.data(),size_t(n))!=1)
            throw std::runtime_error("Falha ao medir executavel SNP");
    }
    Digest out{};unsigned n=0;
    if(!total||EVP_DigestFinal_ex(ctx.get(),out.data(),&n)!=1||n!=out.size())
        throw std::runtime_error("Falha ao medir executavel SNP");
    return out;
}
int device(const char* path,int access=O_RDONLY){
    const int fd=open(path,access|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    struct stat s{};
    if(fd>=0&&(fstat(fd,&s)||s.st_uid||!S_ISCHR(s.st_mode))){::close(fd);return -1;}
    return fd;
}
Bytes get_report(const Challenge& challenge){
    FD fd(device("/dev/sev-guest",O_RDWR));
    snp_report_req req{};
    snp_report_resp out{};
    std::copy(challenge.begin(),challenge.end(),req.user_data);
    snp_guest_request_ioctl cmd{};
    cmd.msg_version=1;
    cmd.req_data=reinterpret_cast<uintptr_t>(&req);
    cmd.resp_data=reinterpret_cast<uintptr_t>(&out);
    if(ioctl(fd.fd,SNP_GET_REPORT,&cmd)||cmd.exitinfo2||word(out.data)!=0||word(out.data+4)!=ReportBytes)
        throw std::runtime_error("Relatorio fresco SEV-SNP indisponivel");
    return Bytes(out.data+32,out.data+32+ReportBytes);
}
using RemoteClock=std::chrono::steady_clock;
using ServiceNonce=std::array<uint8_t,32>;
constexpr size_t RemoteHeader=72;
constexpr char RemoteMagic[]="RXCSNR01";
void remote_require(bool good){
    if(!good)throw std::runtime_error("Autoridade remota SEV-SNP nao confirmou esta operacao");
}
void remote_wait(int fd,short event,RemoteClock::time_point until){
    for(;;){
        const auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(until-RemoteClock::now()).count();
        remote_require(ms>0);
        pollfd p{fd,event,0};const auto n=poll(&p,1,static_cast<int>(ms));
        if(n<0&&errno==EINTR)continue;
        remote_require(n==1&&(p.revents&event)&&!(p.revents&(POLLERR|POLLNVAL)));
        return;
    }
}
void remote_transfer(int fd,uint8_t* data,size_t size,bool output,bool socket,RemoteClock::time_point until){
    for(size_t at=0;at<size;){
        remote_wait(fd,output?POLLOUT:POLLIN,until);
        const auto n=output?(socket?::send(fd,data+at,size-at,MSG_NOSIGNAL) : ::write(fd,data+at,size-at)) : ::read(fd,data+at,size-at);
        if(n<0&&(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK))continue;
        remote_require(n>0);at+=size_t(n);
    }
}
int open_relay(RemoteClock::time_point until){
    constexpr char path[]="/run/randomx-cifra/snp-verifier.sock";
    sockaddr_un endpoint{};
    static_assert(sizeof(path)<=sizeof(endpoint.sun_path),"relay path too long");
    endpoint.sun_family=AF_UNIX;std::copy_n(path,sizeof(path),endpoint.sun_path);
    struct stat st{};
    remote_require(!lstat(path,&st)&&S_ISSOCK(st.st_mode)&&st.st_uid==0&&!(st.st_mode&0002));
    const int raw=::socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    remote_require(raw>=0);
    try {
        if(::connect(raw,reinterpret_cast<const sockaddr*>(&endpoint),sizeof(endpoint))){
            remote_require(errno==EINPROGRESS);
            remote_wait(raw,POLLOUT,until);
            int status=-1;socklen_t size=sizeof(status);
            remote_require(!getsockopt(raw,SOL_SOCKET,SO_ERROR,&status,&size)&&!status);
        }
        ucred actor{};socklen_t size=sizeof(actor);
        remote_require(!getsockopt(raw,SOL_SOCKET,SO_PEERCRED,&actor,&size)&&size==sizeof(actor)&&actor.uid==0);
    }catch(...){::close(raw);throw;}
    return raw;
}
Challenge remote_challenge(const Bytes& wire,const ServiceNonce& nonce){
    remote_require(wire.size()==RemoteHeader+ReportBytes&&!std::memcmp(wire.data(),RemoteMagic,8));
    std::array<uint8_t,RemoteHeader+32> input{};
    std::copy_n(wire.data(),RemoteHeader,input.begin());
    std::copy(nonce.begin(),nonce.end(),input.begin()+RemoteHeader);
    Challenge out{};
    remote_require(digest(EVP_sha512(),input.data(),input.size(),out.data(),out.size()));
    return out;
}
Bytes receipt_input(const Bytes& wire,const ServiceNonce& nonce){
    const char domain[]="RXC-SNP remote approval v1";
    Bytes m;m.insert(m.end(),domain,domain+sizeof(domain));
    m.insert(m.end(),nonce.begin(),nonce.end());m.insert(m.end(),wire.begin(),wire.end());
    return m;
}
std::array<uint8_t,64> sign_receipt(const Bytes& seed,const Bytes& message){
    Key key(EVP_PKEY_new_raw_private_key_ex(nullptr,"ED25519","provider=default",seed.data(),seed.size()),EVP_PKEY_free);
    Md ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    std::array<uint8_t,64> out{};size_t length=out.size();
    remote_require(key&&ctx&&EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,key.get())==1&&
        EVP_DigestSign(ctx.get(),out.data(),&length,message.data(),message.size())==1&&length==out.size());
    return out;
}
}
bool verify(const Bytes& policy,const Bytes& authority,const Bytes& vcek,const Bytes& report,
            const Digest& binary,const Challenge& challenge,const roughtime::Interval& now){
    if(policy.size()!=PolicyBytes||authority.size()!=32||vcek.empty()||vcek.size()>8192||
       report.size()!=ReportBytes||!now.lower||now.lower>=now.upper||
       now.upper>uint64_t(std::numeric_limits<time_t>::max())||std::memcmp(policy.data(),"RXCSNP01",8))return false;
    crypto::require();
    Key signer(EVP_PKEY_new_raw_public_key_ex(nullptr,"ED25519","provider=default",authority.data(),authority.size()),EVP_PKEY_free);
    if(!signed_by(signer.get(),nullptr,policy.data(),SignedPolicy,policy.data()+SignedPolicy,64))return false;
    const uint64_t expiry=load64(policy.data()+8);
    const uint32_t required_platform=word(policy.data()+20);
    // Require the signed validity window to cover the entire time interval.
    if(expiry<=now.upper||expiry-now.lower>90u*86400u||(required_platform&~0x70u)||
       zeros(policy.data()+24,48)||!equal(binary.data(),policy.data()+104,32))return false;
    Digest cert_hash{};
    if(!digest(EVP_sha256(),vcek.data(),vcek.size(),cert_hash.data(),32)||!equal(cert_hash.data(),policy.data()+72,32))
        return false;
    const uint8_t* p=report.data();
    const uint32_t version=word(p);
    const uint64_t flags=load64(p+8);
    // ABI v2/v3: no debug, no migration agent, VMPL0, ECDSA P-384,
    // VCEK (signing-key selector 0), and exact signed reported TCB.
    if((version!=2&&version!=3)||word(p+4)<word(policy.data()+16)||
       (flags&((UINT64_C(1)<<18)|(UINT64_C(1)<<19)))||word(p+0x30)!=0||
       word(p+0x34)!=1||(word(p+0x48)&0x1e)||
       (word(p+0x40)&required_platform)!=required_platform||
       !equal(challenge.data(),p+0x50,64)||!equal(policy.data()+24,p+0x90,48)||
       !equal(policy.data()+136,p+0x180,8)||!equal(policy.data()+136,p+0x38,8)||
       !equal(policy.data()+136,p+0x1e0,8)||!equal(policy.data()+136,p+0x1f0,8))return false;
    const uint8_t* cur=vcek.data();
    Cert certificate(d2i_X509(nullptr,&cur,long(vcek.size())),X509_free);
    time_t earliest=static_cast<time_t>(now.lower),latest=static_cast<time_t>(now.upper);
    if(!certificate||cur!=vcek.data()+vcek.size()||
       X509_cmp_time(X509_get0_notBefore(certificate.get()),&earliest)!=-1||
       X509_cmp_time(X509_get0_notAfter(certificate.get()),&latest)!=1)return false;
    Key pk(X509_get_pubkey(certificate.get()),EVP_PKEY_free);
    char group[32]={};size_t group_size=0;
    if(!pk||!EVP_PKEY_is_a(pk.get(),"EC")||
       EVP_PKEY_get_group_name(pk.get(),group,sizeof(group),&group_size)!=1||
       std::strcmp(group,"secp384r1"))return false;
    const uint8_t* r=p+SignedReport;const uint8_t* s=r+72;
    if(!zeros(r+48,24)||!zeros(s+48,24))return false;
    Num rn(BN_lebin2bn(r,48,nullptr),BN_free),sn(BN_lebin2bn(s,48,nullptr),BN_free);
    Sig signature(ECDSA_SIG_new(),ECDSA_SIG_free);
    if(!rn||!sn||!signature||ECDSA_SIG_set0(signature.get(),rn.get(),sn.get())!=1)return false;
    rn.release();sn.release();
    std::array<uint8_t,128> der{};unsigned char* dest=der.data();
    const int needed=i2d_ECDSA_SIG(signature.get(),nullptr);
    if(needed<=0||size_t(needed)>der.size()||i2d_ECDSA_SIG(signature.get(),&dest)!=needed)return false;
    return signed_by(pk.get(),EVP_sha384(),p,SignedReport,der.data(),size_t(needed));
}
Bytes channel_report(const Challenge& challenge){
    return get_report(challenge);
}
bool verify_channel_report(const Bytes& report,const Digest& binary,const Challenge& challenge){
    // Do not trust certificates, measurement policy or time sent by the peer.
    FD dir(open("/etc/randomx-cifra/snp-channel-client",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    struct stat st{};
    if(fstat(dir.fd,&st)||st.st_uid||(st.st_mode&0022))
        throw std::runtime_error("Diretorio de confianca do canal SNP inseguro");
    const auto authority=load(dir.fd,"snp-authority.pub",32);
    const auto policy=load(dir.fd,"snp-policy.bin",PolicyBytes);
    const auto cert=load(dir.fd,"snp-vcek.der",8192);
    return verify(policy,authority,cert,report,binary,challenge,roughtime::current());
}
bool guest_policy_installed(){
    const int raw=open("/etc/randomx-cifra",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(raw<0&&errno==ENOENT)return false;
    FD dir(raw);struct stat st{};
    remote_require(!fstat(dir.fd,&st)&&!st.st_uid&&!(st.st_mode&0022));
    if(fstatat(dir.fd,"snp-policy.bin",&st,AT_SYMLINK_NOFOLLOW)){
        if(errno==ENOENT)return false;
        remote_require(false);
    }
    remote_require(S_ISREG(st.st_mode)&&!st.st_uid&&!(st.st_mode&0022)&&
                   st.st_nlink==1&&st.st_size==PolicyBytes);
    return true;
}
void require_guest(){
    // Existing VMGenID/signed-seed/TPM and kernel DMA requirements remain.
    std::array<uint8_t,RX_SALT_VM_ID_BYTES> gen{};
    if(rx_salt_generation_id(gen.data())!=1)throw std::runtime_error("VMGenID nao verificado para SEV-SNP");
    FD dir(open("/etc/randomx-cifra",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    struct stat st{};
    if(fstat(dir.fd,&st)||st.st_uid||st.st_mode&0022)throw std::runtime_error("Diretorio de autoridade SNP inseguro");
    const auto authority=load(dir.fd,"snp-authority.pub",32);
    const auto policy=load(dir.fd,"snp-policy.bin",PolicyBytes);
    const auto cert=load(dir.fd,"snp-vcek.der",8192);
    crypto::require();
    const auto binary=executable();
    const auto remote_public=load(dir.fd,"snp-verifier.pub",32);
    remote_require(remote_public.size()==32);
    const auto until=RemoteClock::now()+std::chrono::seconds(15);
    FD relay(open_relay(until));ServiceNonce nonce{};
    remote_transfer(relay.fd,nonce.data(),nonce.size(),false,true,until);
    Bytes wire(RemoteHeader+ReportBytes);
    std::copy_n(RemoteMagic,8,wire.begin());
    rx_secure_random(wire.data()+8,32);
    std::copy(binary.begin(),binary.end(),wire.begin()+40);
    const auto challenge=remote_challenge(wire,nonce);
    const auto report=get_report(challenge);
    std::copy(report.begin(),report.end(),wire.begin()+RemoteHeader);
    remote_transfer(relay.fd,wire.data(),wire.size(),true,true,until);
    std::array<uint8_t,64> receipt{};
    remote_transfer(relay.fd,receipt.data(),receipt.size(),false,true,until);
    const auto m=receipt_input(wire,nonce);
    Key verifier(EVP_PKEY_new_raw_public_key_ex(nullptr,"ED25519","provider=default",remote_public.data(),remote_public.size()),EVP_PKEY_free);
    remote_require(signed_by(verifier.get(),nullptr,m.data(),m.size(),receipt.data(),receipt.size()));
    std::array<uint8_t,RX_SALT_VM_ID_BYTES> after{};
    const auto signed_now=roughtime::current();
    if(!verify(policy,authority,cert,report,binary,challenge,signed_now)||
       rx_salt_generation_id(after.data())!=1||gen!=after)
        throw std::runtime_error("Atestacao SEV-SNP recusada");
}
std::array<uint8_t,64> authorize_remote_request(const Bytes& policy,const Bytes& authority,
    const Bytes& cert,const Bytes& seed,const Bytes& wire,const ServiceNonce& nonce,const roughtime::Interval& now){
    remote_require(seed.size()==32);
    const auto challenge=remote_challenge(wire,nonce);
    Digest binary{};std::copy_n(wire.data()+40,binary.size(),binary.begin());
    const Bytes report(wire.begin()+RemoteHeader,wire.end());
    // An approval is never signed without independently validating the full quote.
    remote_require(verify(policy,authority,cert,report,binary,challenge,now));
    return sign_receipt(seed,receipt_input(wire,nonce));
}
void serve_remote_verifier(){
    crypto::require();
    FD dir(open("/etc/randomx-cifra/verifier",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    struct stat st{};
    remote_require(!fstat(dir.fd,&st)&&!st.st_uid&&!(st.st_mode&0022));
    const auto authority=load(dir.fd,"snp-authority.pub",32);
    const auto policy=load(dir.fd,"snp-policy.bin",PolicyBytes);
    const auto cert=load(dir.fd,"snp-vcek.der",8192);
    const auto seed=load(dir.fd,"snp-verifier.seed",32,true);
    remote_require(seed.size()==32);
    const auto until=RemoteClock::now()+std::chrono::seconds(15);
    for(int fd:{STDIN_FILENO,STDOUT_FILENO}){
        const int mode=fcntl(fd,F_GETFL);
        remote_require(mode>=0&&!fcntl(fd,F_SETFL,mode|O_NONBLOCK));
    }
    ServiceNonce nonce{};rx_secure_random(nonce.data(),nonce.size());
    remote_transfer(STDOUT_FILENO,nonce.data(),nonce.size(),true,false,until);
    Bytes wire(RemoteHeader+ReportBytes);
    remote_transfer(STDIN_FILENO,wire.data(),wire.size(),false,false,until);
    auto receipt=authorize_remote_request(policy,authority,cert,seed,wire,nonce,roughtime::current());
    remote_transfer(STDOUT_FILENO,receipt.data(),receipt.size(),true,false,until);
}
void require_debug_clear(){
    FD fd(device("/dev/rxc_debug_state"));
    if(ioctl(fd.fd,RXC_DEBUG_CHECK,0))
        throw std::runtime_error("Kernel nao confirmou ausencia de breakpoints ativos nesta thread");
}
}}
