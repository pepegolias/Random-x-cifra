#ifndef CIFRA_PENDING_FILE_HPP
#define CIFRA_PENDING_FILE_HPP
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <functional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>
namespace cifra { namespace output {
struct FD {
    int value;
    explicit FD(int fd):value(fd){if(fd<0)throw std::runtime_error(std::strerror(errno));}
    ~FD(){if(value>=0)::close(value);}
    FD(const FD&)=delete;FD& operator=(const FD&)=delete;
};
inline void ensure_new(const std::string& path){
    if(path.empty())throw std::invalid_argument("Caminho de saida vazio");
    struct stat st;
    if(::lstat(path.c_str(),&st)==0)throw std::runtime_error("A saida ja existe; use outro nome");
    if(errno!=ENOENT)throw std::runtime_error("Nao foi possivel verificar o caminho de saida");
}
// Stage complete 0600 files before publication. Each link is atomic and never
// replaces an existing path. A normal failure rolls back only our own inode.
class PendingFile {
    std::string destination_,temporary_;
    bool linked_=false,retained_=false;
    std::function<void()> check_;
    void check(){if(check_)check_();}
    void cleanup() noexcept {
        if(linked_&&!retained_){
            struct stat a,b;
            if(::lstat(temporary_.c_str(),&a)==0&&::lstat(destination_.c_str(),&b)==0&&
               a.st_dev==b.st_dev&&a.st_ino==b.st_ino)::unlink(destination_.c_str());
        }
        if(!temporary_.empty())::unlink(temporary_.c_str());
    }
public:
    PendingFile(const std::string& path,const uint8_t* data,size_t size,std::function<void()> checker={}):destination_(path),check_(std::move(checker)){
        this->check();
        ensure_new(path);std::string pattern=path+".tmp.XXXXXX";
        std::vector<char> name(pattern.begin(),pattern.end());name.push_back(0);
        FD fd(::mkstemp(name.data()));
        try{
            temporary_=name.data();
            if(::fchmod(fd.value,0600)!=0)throw std::runtime_error("Falha ao definir permissoes");
            size_t done=0;while(done<size){check();ssize_t n=::write(fd.value,data+done,std::min<size_t>(size-done,65536));if(n<0&&errno==EINTR)continue;if(n<=0)throw std::runtime_error("Falha ao gravar saida");done+=size_t(n);check();}
            check();
            if(::fsync(fd.value)!=0)throw std::runtime_error("Falha ao sincronizar saida");
            if(::close(fd.value)!=0){fd.value=-1;throw std::runtime_error("Falha ao fechar saida");}fd.value=-1;check();
        }catch(...){
            // name was allocated before mkstemp. It remains available even if
            // assigning temporary_ throws, so cleanup needs no allocation.
            ::unlink(name.data());
            throw;
        }
    }
    ~PendingFile(){cleanup();}
    PendingFile(const PendingFile&)=delete;PendingFile& operator=(const PendingFile&)=delete;
    void publish(){check();if(::link(temporary_.c_str(),destination_.c_str())!=0)throw std::runtime_error("Nao foi possivel criar saida; destino existente ou sistema sem hard links");linked_=true;check();}
    void retain() noexcept {retained_=true;}
};
}}
#endif
