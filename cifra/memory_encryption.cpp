#include "memory_encryption.hpp"
#include <cpuid.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/magic.h>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
namespace cifra { namespace memenc {
namespace {
class Fd {
public:
    const int fd;
    explicit Fd(int n):fd(n){if(n<0)throw std::runtime_error("Evidencia TME/SME indisponivel");}
    ~Fd(){::close(fd);}
    Fd(const Fd&)=delete;Fd& operator=(const Fd&)=delete;
};
std::string contents(int fd,size_t limit){
    std::string out;char bytes[1024];
    for(;;){
        ssize_t n=read(fd,bytes,sizeof(bytes));
        if(n<0&&errno==EINTR)continue;
        if(n<0||size_t(n)>limit-out.size())throw std::runtime_error("Evidencia TME/SME invalida");
        if(n==0)return out;
        out.append(bytes,size_t(n));
    }
}
std::string system_file(const char* name,size_t max){
    Fd file(open(name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));return contents(file.fd,max);
}
bool boot_uuid(const std::string& s){
    if(s.size()!=37||s.back()!='\n')return false;
    for(size_t i=0;i<36;++i){
        if(i==8||i==13||i==18||i==23){if(s[i]!='-')return false;}
        else if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f')))return false;
    }
    return true;
}
bool cpu_snapshot(const std::string& s){
    if(s.size()<2||s.size()>4096||s.back()!='\n')return false;
    for(size_t i=0;i+1<s.size();++i)
        if((s[i]<'0'||s[i]>'9')&&s[i]!=','&&s[i]!='-')return false;
    return s[0]>='0'&&s[0]<='9'&&s[s.size()-2]>='0'&&s[s.size()-2]<='9';
}
std::string intel_record(){
    Fd dir(open("/run",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    struct stat d{};
    if(fstat(dir.fd,&d)||d.st_uid||d.st_mode&0022)
        throw std::runtime_error("Diretorio de evidencia TME inseguro");
    Fd file(openat(dir.fd,"randomx-cifra-memenc.v1",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));
    struct stat s{};struct statfs fs{};
    if(fstat(file.fd,&s)||!S_ISREG(s.st_mode)||s.st_uid||(s.st_mode&0022)||s.st_nlink!=1||
       s.st_size<1||s.st_size>4300||fstatfs(file.fd,&fs)||fs.f_type!=TMPFS_MAGIC)
        throw std::runtime_error("Arquivo de evidencia TME inseguro");
    return contents(file.fd,4300);
}
}
bool match_intel_record(const std::string& record,const std::string& boot,const std::string& cpus){
    return boot_uuid(boot)&&cpu_snapshot(cpus)&&record=="RXC-MEMENC-1\nintel-tme\n"+boot+cpus;
}
bool amd_kernel_flags(const std::string& cpuinfo){
    std::istringstream file(cpuinfo);std::string line;bool found=false;
    while(std::getline(file,line)){
        const auto colon=line.find(':');
        if(colon==std::string::npos)continue;
        const auto key=line.substr(0,colon);
        const auto end=key.find_last_not_of(" \t");
        if(end==std::string::npos||key.substr(0,end+1)!="flags")continue;
        std::istringstream fields(line.substr(colon+1));std::string flag;bool sme=false;
        while(fields>>flag){if(flag=="sme")sme=true;if(flag=="hypervisor")return false;}
        if(!sme)return false;
        found=true;
    }
    return found;
}
void require_active(){
    unsigned a=0,b=0,c=0,d=0;
    if(!__get_cpuid(0,&a,&b,&c,&d))throw std::runtime_error("CPUID indisponivel");
    char vendor[13]={};std::memcpy(vendor,&b,4);std::memcpy(vendor+4,&d,4);std::memcpy(vendor+8,&c,4);
    if(!__get_cpuid(1,&a,&b,&c,&d)||(c&(1u<<31)))
        throw std::runtime_error("Criptografia de memoria fisica nao qualificada nesta VM");
    if(std::strcmp(vendor,"AuthenticAMD")==0){
        if(__get_cpuid(0x8000001f,&a,&b,&c,&d)&&(a&1)&&
           amd_kernel_flags(system_file("/proc/cpuinfo",4*1024*1024)))return;
    }else if(std::strcmp(vendor,"GenuineIntel")==0){
        if(__get_cpuid_count(7,0,&a,&b,&c,&d)&&(c&(1u<<13))){
            const auto cpus=system_file("/sys/devices/system/cpu/online",4096);
            const auto boot=system_file("/proc/sys/kernel/random/boot_id",64);
            if(match_intel_record(intel_record(),boot,cpus)&&cpus==system_file("/sys/devices/system/cpu/online",4096))return;
        }
    }
    throw std::runtime_error("Criptografia de memoria TME/SME ativa nao confirmada");
}
}}
