#ifndef CIFRA_PENDING_FILE_HPP
#define CIFRA_PENDING_FILE_HPP
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <functional>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include <sys/random.h>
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
    bool linked_=false,retained_=false,identified_=false;
    int staging_fd_=-1;
    struct stat inode_{};
    size_t bytes_written_=0;
    std::function<void()> check_;
    void check(){if(check_)check_();}
    static bool same_inode(const struct stat& a,const struct stat& b) noexcept {
        return a.st_dev==b.st_dev && a.st_ino==b.st_ino;
    }
    bool own_name(const std::string& path) const noexcept {
        struct stat st{};
        return identified_ && !path.empty() && ::lstat(path.c_str(),&st)==0 &&
               same_inode(st,inode_);
    }
    bool safe_to_overwrite() const noexcept {
        struct stat st{};
        return staging_fd_>=0 && !linked_ && !retained_ && own_name(temporary_) &&
               ::fstat(staging_fd_,&st)==0 && same_inode(st,inode_) &&
               S_ISREG(st.st_mode) && st.st_uid==geteuid() && st.st_nlink==1 &&
               st.st_size>=0 && static_cast<uintmax_t>(st.st_size)==bytes_written_;
    }
    static bool fill_random(uint8_t* p,size_t count) noexcept {
        while(count) {
            const auto n=::getrandom(p,count,GRND_NONBLOCK);
            if(n<0&&errno==EINTR)continue;
            if(n<=0)return false;
            p+=n;count-=static_cast<size_t>(n);
        }
        return true;
    }
    bool overwrite_pass(bool random) const noexcept {
        uint8_t buffer[4096]{};
        for(size_t offset=0;offset<bytes_written_;) {
            if(!safe_to_overwrite())return false;
            const auto count=std::min(bytes_written_-offset,sizeof(buffer));
            if(random && !fill_random(buffer,count))return false;
            size_t done=0;
            while(done<count) {
                const auto n=::pwrite(staging_fd_,buffer+done,count-done,
                                      static_cast<off_t>(offset+done));
                if(n<0&&errno==EINTR)continue;
                if(n<=0)return false;
                done+=static_cast<size_t>(n);
            }
            offset+=count;
        }
        int result;
        do{result=::fdatasync(staging_fd_);}while(result<0&&errno==EINTR);
        return result==0;
    }
    void cleanup() noexcept {
        // Never overwrite a published file, even if a later step fails.
        // Work only on the original descriptor of an unpublished stage.
        if(!linked_ && !retained_ && bytes_written_!=0 && own_name(temporary_)) {
            constexpr size_t max_cleanup=128*1024*1024;
            bool first=false, second=false;
            if(bytes_written_<=max_cleanup && safe_to_overwrite()) {
                first=overwrite_pass(true);
                if(safe_to_overwrite())second=overwrite_pass(false);
            }
            if(!first || !second) {
                static const char warning[]="Limpeza logica de temporario incompleta.\n";
                (void)::write(STDERR_FILENO,warning,sizeof(warning)-1);
            }
        }
        if(linked_&&!retained_&&own_name(destination_)) (void)::unlink(destination_.c_str());
        if(own_name(temporary_)) (void)::unlink(temporary_.c_str());
        if(staging_fd_>=0){(void)::close(staging_fd_);staging_fd_=-1;}
    }
public:
    PendingFile(const std::string& path,const uint8_t* data,size_t size,std::function<void()> checker={}):destination_(path),check_(std::move(checker)){
        this->check();
        ensure_new(path);std::string pattern=path+".tmp.XXXXXX";
        std::vector<char> name(pattern.begin(),pattern.end());name.push_back(0);
        FD fd(::mkstemp(name.data()));
        try{
            if(::fstat(fd.value,&inode_) || !S_ISREG(inode_.st_mode) ||
               inode_.st_nlink!=1 || inode_.st_uid!=geteuid())
                throw std::runtime_error("Nao foi possivel verificar o temporario");
            identified_=true;
            temporary_=name.data();
            staging_fd_=::fcntl(fd.value,F_DUPFD_CLOEXEC,0);
            if(staging_fd_<0)throw std::runtime_error("Nao foi possivel reter o descritor do temporario");
            if(::fchmod(fd.value,0600)!=0)throw std::runtime_error("Falha ao definir permissoes");
            while(bytes_written_<size){
                check();
                const auto n=::write(fd.value,data+bytes_written_,std::min<size_t>(size-bytes_written_,65536));
                if(n<0&&errno==EINTR)continue;
                if(n<=0)throw std::runtime_error("Falha ao gravar saida");
                bytes_written_+=static_cast<size_t>(n);
                check();
            }
            check();
            if(::fsync(fd.value)!=0)throw std::runtime_error("Falha ao sincronizar saida");
            if(::close(fd.value)!=0){fd.value=-1;throw std::runtime_error("Falha ao fechar saida");}fd.value=-1;check();
        }catch(...){
            cleanup();
            if(temporary_.empty() && identified_) {
                struct stat current{};
                if(::lstat(name.data(),&current)==0 && same_inode(current,inode_))
                    (void)::unlink(name.data());
            }
            throw;
        }
    }
    ~PendingFile(){cleanup();}
    PendingFile(const PendingFile&)=delete;PendingFile& operator=(const PendingFile&)=delete;
    void publish(){check();if(!own_name(temporary_) || ::link(temporary_.c_str(),destination_.c_str())!=0)throw std::runtime_error("Nao foi possivel criar saida; destino existente ou sistema sem hard links");linked_=true;check();}
    void retain() noexcept {retained_=true;}
};
}}
#endif
