#include "power_guard.hpp"
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <sys/random.h>
#include <sys/un.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace cifra { namespace power {
namespace {
int64_t nanos(clockid_t clock){
    timespec now{};
    if(::clock_gettime(clock,&now)||now.tv_sec<0||now.tv_sec>INT64_MAX/1000000000-1||
       now.tv_nsec<0||now.tv_nsec>=1000000000)throw std::runtime_error("Clock de energia indisponivel");
    return int64_t(now.tv_sec)*1000000000+now.tv_nsec;
}
struct Gap { int64_t min,max; };
Gap sleep_gap(){
    // BOOTTIME includes suspension; MONOTONIC does not. Bound syscall
    // scheduling jitter by reading MONOTONIC on both sides.
    const auto before=nanos(CLOCK_MONOTONIC),boot=nanos(CLOCK_BOOTTIME),after=nanos(CLOCK_MONOTONIC);
    if(after<before)throw std::runtime_error("Clock de energia inconsistente");
    return {boot-after,boot-before};
}
// Abstract sockets leave no filesystem entry; every peer is checked by the kernel.
struct Address {
    sockaddr_un value{};
    socklen_t size=0;
    explicit Address(pid_t pid) {
        value.sun_family=AF_UNIX;
        const int n=std::snprintf(value.sun_path+1,sizeof(value.sun_path)-1,
            "rxcifra-power-v1-%lu-%ld",static_cast<unsigned long>(geteuid()),static_cast<long>(pid));
        if(n<=0||size_t(n)>=sizeof(value.sun_path)-1)
            throw std::runtime_error("Endereco de energia invalido");
        size=static_cast<socklen_t>(offsetof(sockaddr_un,sun_path)+1+n);
    }
    const sockaddr* addr() const { return reinterpret_cast<const sockaddr*>(&value); }
};
bool valid_peer(int fd,pid_t pid=0) {
    ucred peer{};socklen_t n=sizeof(peer);
    return getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&n)==0 && n==sizeof(peer)
        && peer.uid==geteuid() && peer.pid>0 && (!pid||peer.pid==pid);
}
void seed_session(unsigned char* p,size_t n){
    while(n){
        const ssize_t got=getrandom(p,n,0);
        if(got<0&&errno==EINTR)continue;
        if(got<=0)throw std::runtime_error("Marcador de energia indisponivel");
        p+=got;n-=static_cast<size_t>(got);
    }
}
pid_t keeper(int fd){
    posix_spawn_file_actions_t actions;
    if(posix_spawn_file_actions_init(&actions))
        throw std::runtime_error("Inibidor de energia indisponivel");
    const int a=posix_spawn_file_actions_adddup2(&actions,fd,STDIN_FILENO);
    const int b=posix_spawn_file_actions_adddup2(&actions,fd,STDOUT_FILENO);
    const int c=posix_spawn_file_actions_addclosefrom_np(&actions,STDERR_FILENO+1);
    const int d=posix_spawn_file_actions_addopen(&actions,STDERR_FILENO,"/dev/null",O_WRONLY,0);
    // Fixed executable paths and environment. No key, password, or archive
    // argument is ever passed to the keeper. The socket carries only a ping.
    char program[]="/usr/bin/systemd-inhibit",what[]="--what=sleep:shutdown",
         mode[]="--mode=block",who[]="--who=RandomX-Cifra",
         why[]="--why=Limpeza de segredos antes da suspensao",end[]="--",
         cat[]="/usr/bin/cat",path[]="PATH=/usr/bin:/bin",lang[]="LANG=C";
    char* argv[]={program,what,mode,who,why,end,cat,nullptr};
    char* env[]={path,lang,nullptr};
    pid_t pid=-1;
    const int r=(a||b||c||d)?EINVAL:posix_spawn(&pid,program,&actions,nullptr,argv,env);
    posix_spawn_file_actions_destroy(&actions);
    if(r||pid<=0)throw std::runtime_error("Nao foi possivel iniciar inibidor de energia");
    return pid;
}
}
void request_cleanup(pid_t target){
    struct Fd {
        int value=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
        ~Fd(){if(value>=0)::close(value);}
    } peer;
    const Address address(target);
    if(peer.value<0||connect(peer.value,address.addr(),address.size)!=0||!valid_peer(peer.value,target))
        throw std::runtime_error("Operacao da cifra nao encontrada ou nao autorizada");
    // EOF, timeout, a forged peer, and every response other than the
    // explicit post-cleanup acknowledgment mean NOT ready to sleep.
    pollfd fd{peer.value,POLLIN,0};
    char ack=0;
    if(poll(&fd,1,120000)!=1||!(fd.revents&POLLIN)||
       recv(peer.value,&ack,1,MSG_TRUNC|MSG_DONTWAIT)!=1||ack!='Z')
        throw std::runtime_error("Limpeza nao confirmada; nao suspenda");
}
Guard::Guard(std::atomic<bool>& cancel):cancel_(cancel) {
    int fds[2];
    if(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,fds))
        throw std::runtime_error("Canal local de energia indisponivel");
    socket_=fds[0];
    try {
        // A closed standard fd could cause spawn dup2 actions to replace the
        // wrong endpoint. Refuse unusual invocation instead of weakening it.
        if(fds[0]<=STDERR_FILENO||fds[1]<=STDERR_FILENO)
            throw std::runtime_error("Descritores padrao indisponiveis");
        child_=keeper(fds[1]);
        ::close(fds[1]);fds[1]=-1;
        const char ping='R';
        if(send(socket_,&ping,1,MSG_NOSIGNAL)!=1)
            throw std::runtime_error("Inibidor de energia indisponivel");
        pollfd ready{socket_,POLLIN,0};
        char answer=0;
        if(poll(&ready,1,5000)!=1||ready.revents!=POLLIN||
           recv(socket_,&answer,1,MSG_DONTWAIT)!=1||answer!=ping)
            throw std::runtime_error("Logind nao confirmou bloqueio de suspensao");
        seed_session(session_.data(),session_.size());
        const Address address(getpid());
        listener_=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
        if(listener_<0||bind(listener_,address.addr(),address.size)||listen(listener_,4))
            throw std::runtime_error("Canal de preparacao de suspensao indisponivel");
        const auto base=sleep_gap();
        if(cancel_.load(std::memory_order_relaxed))
            throw std::runtime_error("Operacao interrompida");
        monitor_=std::thread([this,base]{
            try {
                pollfd p[]={{socket_,POLLIN,0},{listener_,POLLIN,0}};
                while(!leaving_.load(std::memory_order_acquire)){
                    const int r=poll(p,2,200);
                    if(r<0&&errno==EINTR)continue;
                    if(r<0 || p[0].revents || (p[1].revents&(POLLERR|POLLHUP|POLLNVAL)) ||
                       sleep_gap().min-base.max>50000000){
                        if(!leaving_.load(std::memory_order_acquire))
                            cancel_.store(true,std::memory_order_release);
                        return;
                    }
                    if(p[1].revents&POLLIN){
                        int peer=accept4(listener_,nullptr,nullptr,SOCK_CLOEXEC|SOCK_NONBLOCK);
                        if(peer<0)continue;
                        if(!valid_peer(peer)){::close(peer);continue;}
                        requester_=peer; // read only after joining this thread
                        cancel_.store(true,std::memory_order_release);
                        return;
                    }
                }
            }catch(...){
                if(!leaving_.load(std::memory_order_acquire))
                    cancel_.store(true,std::memory_order_release);
            }
        });
    }catch(...){
        if(fds[1]>=0)::close(fds[1]);
        close();throw;
    }
}
Guard::~Guard(){close();}
void Guard::close(bool cleaned) noexcept {
    leaving_.store(true,std::memory_order_release);
    if(socket_>=0)shutdown(socket_,SHUT_RDWR);
    if(monitor_.joinable())monitor_.join();
    if(listener_>=0){::close(listener_);listener_=-1;}
    explicit_bzero(session_.data(),session_.size());
    if(socket_>=0){::close(socket_);socket_=-1;}
    if(child_>0){
        // Close the local pipe first, allowing the keeper to exit on EOF.
        for(unsigned attempt=0;attempt<50;++attempt){
            int status=0;const pid_t r=waitpid(child_,&status,WNOHANG);
            if(r==child_||(r<0&&errno==ECHILD)){child_=-1;break;}
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        // Only our unreaped child can have this PID.
        if(child_>0&&waitpid(child_,nullptr,WNOHANG)==0){
            (void)kill(child_,SIGKILL);
            while(waitpid(child_,nullptr,0)<0&&errno==EINTR){}
        }
        child_=-1;
    }
    if(requester_>=0){
        if(cleaned){
            const char ack='Z';
            (void)send(requester_,&ack,1,MSG_NOSIGNAL|MSG_DONTWAIT);
        }
        ::close(requester_); requester_=-1;
    }
}
}}
