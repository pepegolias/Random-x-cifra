#pragma once
#include "pending_file.hpp"
#include <atomic>
#include <fcntl.h>
#include <linux/magic.h>
#include <sys/vfs.h>

namespace cifra { namespace output {

class VolatileOutputError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Resolve the parent once. Subsequent checks, writes, publication and
// rollback use the same directory fd, not the caller's path again.
class VolatileDestination {
    std::string name_;
    FD dir_;

    static std::string name(const std::string& path) {
        const auto index=path.find_last_of('/');
        const auto leaf=path.substr(index==std::string::npos ? 0 : index+1);
        if(leaf.empty() || leaf=="." || leaf==".." || path.find('\0')!=std::string::npos)
            throw VolatileOutputError("Saida sensivel: nome invalido");
        return leaf;
    }
    static int open_dir(const std::string& path) {
        const auto cut=path.find_last_of('/');
        const auto parent=cut==std::string::npos ? "." : cut==0 ? "/" : path.substr(0,cut);
        const int fd=::open(parent.c_str(),O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW);
        if(fd<0)throw VolatileOutputError("Saida sensivel: diretorio nao pode ser aberto com seguranca");
        return fd;
    }
public:
    explicit VolatileDestination(const std::string& path):name_(name(path)),dir_(open_dir(path)) {
        struct stat st{};
        struct statfs fs{};
        if(::fstat(dir_.value,&st) || !S_ISDIR(st.st_mode) ||
           (st.st_uid!=0 && st.st_uid!=geteuid()) || (st.st_mode&(S_IWGRP|S_IWOTH)))
            throw VolatileOutputError("Saida sensivel: diretorio nao confiavel ou com escrita compartilhada");
        if(::fstatfs(dir_.value,&fs) || fs.f_type!=RAMFS_MAGIC)
            throw VolatileOutputError("Saida sensivel exige diretorio ramfs; tmpfs e disco sao recusados");
        ensure_new();
    }
    VolatileDestination(const VolatileDestination&)=delete;
    VolatileDestination& operator=(const VolatileDestination&)=delete;
    int dir() const noexcept {return dir_.value;}
    const std::string& leaf() const noexcept {return name_;}
    void ensure_new() const {
        struct stat st{};
        if(::fstatat(dir(),leaf().c_str(),&st,AT_SYMLINK_NOFOLLOW)==0)
            throw VolatileOutputError("Saida sensivel ja existe; nada foi substituido");
        if(errno!=ENOENT)throw VolatileOutputError("Nao foi possivel verificar a saida sensivel");
    }
};

// No plaintext reaches write() until both the pinned parent and the newly
// opened inode have passed the RAMFS check.
class VolatilePendingFile {
    const VolatileDestination& dest_;
    std::string stage_;
    struct stat own_{};
    bool owned_=false, linked_=false, retained_=false;
    std::function<void()> check_;
    void check(){if(check_)check_();}
    bool same(const std::string& leaf) const noexcept {
        struct stat st{};
        return owned_ && ::fstatat(dest_.dir(),leaf.c_str(),&st,AT_SYMLINK_NOFOLLOW)==0 &&
               st.st_dev==own_.st_dev && st.st_ino==own_.st_ino;
    }
    void cleanup() noexcept {
        if(linked_ && !retained_ && same(dest_.leaf()))
            (void)::unlinkat(dest_.dir(),dest_.leaf().c_str(),0);
        if(!stage_.empty() && same(stage_))
            (void)::unlinkat(dest_.dir(),stage_.c_str(),0);
    }
    int create() {
        static std::atomic<unsigned long> sequence{0};
        for (unsigned tries=0;tries<64;++tries) {
            stage_=".rxc.volatile."+std::to_string(getpid())+"."+std::to_string(sequence++);
            if(stage_==dest_.leaf())continue;
            int fd=::openat(dest_.dir(),stage_.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
            if(fd>=0)return fd;
            if(errno!=EEXIST)break;
        }
        throw VolatileOutputError("Nao foi possivel criar saida sensivel em ramfs");
    }
public:
    VolatilePendingFile(const VolatileDestination& dest,const uint8_t* data,std::size_t size,
                        std::function<void()> checker={}):dest_(dest),check_(std::move(checker)) {
        check();
        dest_.ensure_new();
        FD fd(create());
        try {
            if(::fstat(fd.value,&own_))
                throw VolatileOutputError("Nao foi possivel identificar a saida sensivel");
            owned_=true;
            struct statfs fs{};
            if(!S_ISREG(own_.st_mode) || own_.st_nlink!=1 || own_.st_uid!=geteuid() ||
               ::fstatfs(fd.value,&fs) || fs.f_type!=RAMFS_MAGIC)
                throw VolatileOutputError("Inode de saida sensivel nao esta em ramfs");
            if(::fchmod(fd.value,0600))
                throw VolatileOutputError("Falha ao definir permissoes da saida sensivel");
            for(std::size_t used=0;used<size;) {
                check();
                const auto n=::write(fd.value,data+used,std::min<std::size_t>(size-used,65536));
                if(n<0 && errno==EINTR)continue;
                if(n<=0)throw VolatileOutputError("Falha ao gravar saida sensivel em ramfs");
                used+=static_cast<std::size_t>(n);
                check();
            }
            const int closed=::close(fd.value);
            fd.value=-1;
            if(closed)throw VolatileOutputError("Falha ao fechar saida sensivel");
            check();
        }catch(...){cleanup();throw;}
    }
    ~VolatilePendingFile(){cleanup();}
    VolatilePendingFile(VolatileDestination&&,const uint8_t*,std::size_t,
                        std::function<void()> = {})=delete;
    VolatilePendingFile(const VolatilePendingFile&)=delete;
    VolatilePendingFile& operator=(const VolatilePendingFile&)=delete;
    void publish() {
        check();
        if(!same(stage_) || ::linkat(dest_.dir(),stage_.c_str(),dest_.dir(),dest_.leaf().c_str(),0))
            throw VolatileOutputError("Nao foi possivel publicar a saida sensivel");
        linked_=true;
        check();
    }
    void retain() noexcept {retained_=true;}
};
}}
