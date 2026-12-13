#include "swap_guard.hpp"
#include "crypto_runtime.hpp"
#include "secure_memory.hpp"
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <memory>
#include <openssl/evp.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unistd.h>

namespace cifra { namespace swapguard {
namespace {
std::string small_file(const std::string& path,size_t cap){
    const int fd=open(path.c_str(),O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)throw std::runtime_error("Politica de swap indisponivel");
    struct Close {int fd;~Close(){::close(fd);}} close{fd};
    std::string out;char data[512];
    for(;;){
        auto n=read(fd,data,sizeof(data));
        if(n<0&&errno==EINTR)continue;
        if(n<0||size_t(n)>cap-out.size())throw std::runtime_error("Politica de swap ilegivel");
        if(!n)return out;
        out.append(data,size_t(n));
    }
}
constexpr size_t Page=4096,Tag=16;
using Ctx=std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)>;
void require(int code){if(code!=1)throw std::runtime_error("Falha de cifragem temporaria da matriz");}
}
bool strict_zero(const std::string& input){return input=="0\n"||input=="0";}
bool no_active_swap(const std::string& input){
    std::istringstream file(input);std::string header,entry;
    if(!std::getline(file,header))return false;
    std::istringstream h(header);std::string a,b,c,d,e,extra;
    if(!(h>>a>>b>>c>>d>>e)||(h>>extra)||a!="Filename"||b!="Type"||c!="Size"||d!="Used"||e!="Priority")return false;
    return !(file>>entry);
}
void require_no_swap(){
    // Do not change global swapon/swapoff, other workloads, or disks.
    if(!no_active_swap(small_file("/proc/swaps",32768)))
        throw std::runtime_error("Swap ativo ou estado nao verificavel");
    std::istringstream cgroups(small_file("/proc/self/cgroup",8192));
    std::string line,path;
    while(std::getline(cgroups,line))if(line.compare(0,3,"0::")==0){
        if(!path.empty())throw std::runtime_error("Cgroup de swap ambiguo");
        path=line.substr(3);
    }
    if(path.empty()||path[0]!='/'||path.find("..")!=std::string::npos)
        throw std::runtime_error("Cgroup v2 de swap indisponivel");
    std::string root="/sys/fs/cgroup";
    if(path!="/")root+=path;
    if(!strict_zero(small_file(root+"/memory.swap.max",32))||
       !strict_zero(small_file(root+"/memory.swap.current",32)))
        throw std::runtime_error("Cgroup deve ter limite e uso de swap iguais a zero");
}
void protect_idle(uint8_t* matrix,size_t bytes,void(*while_sealed)(void*),void* context){
    if(!matrix||!bytes||bytes%Page||bytes>size_t(1024)*1024*1024||!while_sealed)
        throw std::invalid_argument("Extensao da janela cifrada invalida");
    try{
        crypto::require();
        rxsecure::Array<uint8_t,32> key{};rx_secure_random(key.data(),key.size());
        rxsecure::Bytes tags((bytes/Page)*Tag);
        Ctx ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);
        if(!ctx)throw std::runtime_error("Cifra temporaria indisponivel");
        std::array<uint8_t,12> nonce{};
        std::array<uint8_t,16> final{};
        for(int encrypt=1;encrypt>=0;--encrypt){
            for(size_t i=0;i<bytes/Page;++i){
                // This key is unique to this idle interval. Nonce indices are
                // unique under it and are bound to the Poly1305 tag.
                for(unsigned b=0;b<8;++b)nonce[4+b]=uint8_t(uint64_t(i)>>(8*b));
                require(EVP_CipherInit_ex(ctx.get(),EVP_chacha20_poly1305(),nullptr,key.data(),nonce.data(),encrypt));
                if(!encrypt)require(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_TAG,Tag,tags.data()+i*Tag));
                int len=0,last=0;uint8_t* data=matrix+i*Page;
                require(EVP_CipherUpdate(ctx.get(),data,&len,data,Page));
                require(EVP_CipherFinal_ex(ctx.get(),final.data(),&last));
                if(len!=Page||last!=0)throw std::runtime_error("Comprimento inesperado da matriz temporaria");
                if(encrypt)require(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_GET_TAG,Tag,tags.data()+i*Tag));
            }
            if(encrypt)while_sealed(context);
        }
    }catch(...){rx_secure_wipe(matrix,bytes);throw;}
}
void protect_cli_idle(uint8_t* memory,size_t size,void(*check)(void*),void* context){
    struct Guarded {void(*check)(void*);void* context;} call{check,context};
    protect_idle(memory,size,[](void* arg){
        auto& c=*static_cast<Guarded*>(arg);
        require_no_swap();c.check(c.context);
    },&call);
}
}}
