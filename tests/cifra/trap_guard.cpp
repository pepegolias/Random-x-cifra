#include "trap_guard.hpp"
#include "kdf_seccomp.hpp"
#include <atomic>
#include <cstdio>
#include <new>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>

int main(){
    static_assert(ATOMIC_INT_LOCK_FREE==2,"test gate requires lock-free atomics");
    void* page=mmap(nullptr,4096,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    if(page==MAP_FAILED)return 1;
    auto* go=new(page) std::atomic<unsigned>(0);
    for(bool restricted : {false,true}){
        for(unsigned scenario=0;scenario<5;++scenario){
            if(restricted&&scenario==2)continue; // raise() uses syscalls outside the worker filter.
            go->store(0,std::memory_order_relaxed);
            int ready[2];
            if(pipe(ready))return 1;
            const pid_t child=fork();
            if(child<0)return 1;
            if(child==0){
                close(ready[0]);
                if(dup2(ready[1],STDERR_FILENO)<0)_exit(9);
                close(ready[1]);
                rlimit limit{0,0};
                if(setrlimit(RLIMIT_CORE,&limit))_exit(10);
                if(scenario!=4)cifra::cet::install_trap_guard();
                if(restricted){
                    if(prctl(PR_SET_NO_NEW_PRIVS,1L,0L,0L,0L))_exit(11);
                    rxargon::restrict_kdf_worker();
                }
                if(write(STDERR_FILENO,"R",1)!=1)_exit(12);
                while(!go->load(std::memory_order_acquire)){}
                if(scenario==2)raise(SIGTRAP);
                if(scenario==3){
#if defined(__x86_64__)
                    __asm__ volatile("int3");
#elif defined(__aarch64__)
                    __asm__ volatile("brk #0");
#else
#error Test requires a hardware SIGTRAP instruction
#endif
                    _exit(14);
                }
                _exit(0);
            }
            close(ready[1]);
            char byte=0;
            if(read(ready[0],&byte,1)!=1||byte!='R')return 1;
            close(ready[0]);
            if((scenario==0||scenario==4)&&kill(child,SIGTRAP))return 1;
            if(scenario==1&&sigqueue(child,SIGTRAP,sigval{}))return 1;
            go->store(1,std::memory_order_release);
            int status=0;
            if(waitpid(child,&status,0)!=child)return 1;
            if(scenario==4){
                if(!WIFSIGNALED(status)||WTERMSIG(status)!=SIGTRAP)return 1;
            }else if(!WIFEXITED(status)||WEXITSTATUS(status)!=(scenario==3?128+SIGTRAP:0)){
                std::fprintf(stderr,"Unexpected child status %d (case %u, seccomp %d)\n",status,scenario,restricted);
                return 1;
            }
        }
    }
    if(munmap(page,4096))return 1;
    std::puts("PASS: external SIGTRAP filtered, hardware trap fatal, default control unchanged");
}
