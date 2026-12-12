#include "snp_attestation.hpp"
#include "crypto_runtime.hpp"
#include "instance_entropy.hpp"
#include "rxc_debug_uapi.h"
#include <algorithm>
#include <cerrno>
#include <cstring>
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
Bytes load(int parent,const char* name,size_t max){
    FD f(openat(parent,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
    struct stat s{};
    if(fstat(f.fd,&s)||s.st_uid!=0||s.st_mode&0022||s.st_nlink!=1||!S_ISREG(s.st_mode)||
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
}
bool verify(const Bytes& policy,const Bytes& authority,const Bytes& vcek,const Bytes& report,
            const Digest& binary,const Challenge& challenge,std::time_t now){
    if(policy.size()!=PolicyBytes||authority.size()!=32||vcek.empty()||vcek.size()>8192||
       report.size()!=ReportBytes||now<=0||std::memcmp(policy.data(),"RXCSNP01",8))return false;
    crypto::require();
    Key signer(EVP_PKEY_new_raw_public_key_ex(nullptr,"ED25519","provider=default",authority.data(),authority.size()),EVP_PKEY_free);
    if(!signed_by(signer.get(),nullptr,policy.data(),SignedPolicy,policy.data()+SignedPolicy,64))return false;
    const uint64_t expiry=load64(policy.data()+8);
    const uint32_t required_platform=word(policy.data()+20);
    if(expiry<=uint64_t(now)||expiry-uint64_t(now)>90u*86400u||(required_platform&~0x70u)||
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
    if(!certificate||cur!=vcek.data()+vcek.size()||
       X509_cmp_time(X509_get0_notBefore(certificate.get()),&now)!=-1||
       X509_cmp_time(X509_get0_notAfter(certificate.get()),&now)!=1)return false;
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
    rxsecure::Array<uint8_t,64> nonce_and_binary{};
    rx_secure_random(nonce_and_binary.data(),32);
    std::copy(binary.begin(),binary.end(),nonce_and_binary.begin()+32);
    Challenge challenge{};
    if(!digest(EVP_sha512(),nonce_and_binary.data(),nonce_and_binary.size(),challenge.data(),64))
        throw std::runtime_error("Desafio de atestacao SNP falhou");
    const auto report=get_report(challenge);
    std::array<uint8_t,RX_SALT_VM_ID_BYTES> after{};
    if(!verify(policy,authority,cert,report,binary,challenge,std::time(nullptr))||
       rx_salt_generation_id(after.data())!=1||gen!=after)
        throw std::runtime_error("Atestacao SEV-SNP recusada");
}
void require_debug_clear(){
    FD fd(device("/dev/rxc_debug_state"));
    if(ioctl(fd.fd,RXC_DEBUG_CHECK,0))
        throw std::runtime_error("Kernel nao confirmou ausencia de breakpoints ativos nesta thread");
}
}}
