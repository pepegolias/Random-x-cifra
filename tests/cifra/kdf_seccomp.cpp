// Real Linux seccomp, disposable child per assertion; no secrets and no network I/O.
#include "kdf_seccomp.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <signal.h>
#include <stdexcept>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
namespace {
enum Test { MissingNnp, Allowed, Open, Socket, Process, Stdout };
void run(Test test) {
    const pid_t child=fork();
    if(child<0)throw std::runtime_error("fork fixture");
    if(child==0) {
        const rlimit zero={0,0};
        if(setrlimit(RLIMIT_CORE,&zero))_exit(80);
        if(test!=MissingNnp&&prctl(PR_SET_NO_NEW_PRIVS,1L,0L,0L,0L))_exit(81);
        try {rxargon::restrict_kdf_worker();}
        catch(const std::exception& e){
            _exit(test==MissingNnp && std::strstr(e.what(),"NO_NEW_PRIVS")?0:82);
        }
        switch(test){
        case Allowed: {
            unsigned char data[32];
            long n=rx_direct_syscall6(SYS_getrandom,reinterpret_cast<long>(data),sizeof(data),0,0,0,0);
            _exit(n==sizeof(data)?0:83);
        }
        case Open: (void)open("/dev/null",O_RDONLY);break;
        case Socket:(void)socket(AF_UNIX,SOCK_STREAM,0);break;
        case Process:(void)fork();break;
        case Stdout:(void)write(STDOUT_FILENO,"unexpected\n",11);break;
        default:break;
        }
        _exit(84);
    }
    int status;pid_t n;
    do{n=waitpid(child,&status,0);}while(n<0&&errno==EINTR);
    if(n!=child)throw std::runtime_error("waitpid fixture");
    if(test<=Allowed) {
        if(!WIFEXITED(status)||WEXITSTATUS(status)!=0) {
            std::fprintf(stderr,"case %d returned wait status %d\n",test,status);
            throw std::runtime_error("expected protected setup or allowed exit");
        }
    } else if(!WIFSIGNALED(status)||WTERMSIG(status)!=SIGSYS) {
        throw std::runtime_error("forbidden syscall did not terminate the child with SIGSYS");
    }
}
}
int main(){try{
    alarm(15);
    // If the outer runner imposed NNP, it cannot be cleared for a negative test.
    const bool can_test_missing=prctl(PR_GET_NO_NEW_PRIVS,0L,0L,0L,0L)==0;
    if(can_test_missing)run(MissingNnp);
    for(Test test:{Allowed,Open,Socket,Process,Stdout})run(test);
    std::puts(can_test_missing?"PASS six kernel seccomp cases":"PASS five kernel seccomp cases (outer NNP already set)");
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
