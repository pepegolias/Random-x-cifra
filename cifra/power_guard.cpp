#include "power_guard.hpp"
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <ctime>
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
pid_t keeper(int fd){
    posix_spawn_file_actions_t actions;
    if(posix_spawn_file_actions_init(&actions))
        throw std::runtime_error("Inibidor de energia indisponivel");
    const int a=posix_spawn_file_actions_adddup2(&actions,fd,STDIN_FILENO);
    const int b=posix_spawn_file_actions_adddup2(&actions,fd,STDOUT_FILENO);
    // Fixed executable paths and environment. No key, password, or archive
    // argument is ever passed to the keeper. The socket carries only a ping.
    char program[]="/usr/bin/systemd-inhibit",what[]="--what=sleep:shutdown",
         mode[]="--mode=block",who[]="--who=RandomX-Cifra",
         why[]="--why=Limpeza de segredos antes da suspensao",end[]="--",
         cat[]="/usr/bin/cat",path[]="PATH=/usr/bin:/bin",lang[]="LANG=C";
    char* argv[]={program,what,mode,who,why,end,cat,nullptr};
    char* env[]={path,lang,nullptr};
    pid_t pid=-1;
    const int r=(a||b)?EINVAL:posix_spawn(&pid,program,&actions,nullptr,argv,env);
    posix_spawn_file_actions_destroy(&actions);
    if(r||pid<=0)throw std::runtime_error("Nao foi possivel iniciar inibidor de energia");
    return pid;
}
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
        const auto base=sleep_gap();
        if(cancel_.load(std::memory_order_relaxed))
            throw std::runtime_error("Operacao interrompida");
        monitor_=std::thread([this,base]{
            try {
                pollfd p{socket_,POLLIN,0};
                while(!leaving_.load(std::memory_order_acquire)){
                    const int r=poll(&p,1,200);
                    if(r<0&&errno==EINTR)continue;
                    if(r!=0||sleep_gap().min-base.max>50000000){
                        if(!leaving_.load(std::memory_order_acquire))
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
void Guard::close() noexcept {
    leaving_.store(true,std::memory_order_release);
    if(socket_>=0)shutdown(socket_,SHUT_RDWR);
    if(monitor_.joinable())monitor_.join();
    if(socket_>=0){::close(socket_);socket_=-1;}
    if(child_>0){
        // Close the local pipe first, allowing the keeper to exit on EOF.
        for(unsigned attempt=0;attempt<50;++attempt){
            int status=0;const pid_t r=waitpid(child_,&status,WNOHANG);
            if(r==child_||(r<0&&errno==ECHILD)){child_=-1;return;}
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        // Only our unreaped child can have this PID.
        if(waitpid(child_,nullptr,WNOHANG)==0){
            (void)kill(child_,SIGTERM);
            while(waitpid(child_,nullptr,0)<0&&errno==EINTR){}
        }
        child_=-1;
    }
}
}}
