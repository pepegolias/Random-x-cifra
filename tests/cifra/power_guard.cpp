// Test-only stand-in for logind; no power transition or system changes.
#include "power_guard.hpp"
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <spawn.h>
#include <stdexcept>
#include <thread>
#include <unistd.h>
#include <sys/wait.h>
namespace {
std::atomic<int> simulated_suspend{0};
enum Mode {Normal,Deny,Wrong};
Mode mode=Normal;
pid_t keeper_pid=-1;
unsigned checks=0;
void check(bool ok,const char* reason){if(!ok)throw std::runtime_error(reason);++checks;}
void wait_cancel(std::atomic<bool>& cancel){
    for(unsigned i=0;i<50&&!cancel.load();++i)std::this_thread::sleep_for(std::chrono::milliseconds(20));
}
}
extern "C" int __real_clock_gettime(clockid_t,timespec*);
extern "C" int __wrap_clock_gettime(clockid_t c,timespec* t){
    const int rc=__real_clock_gettime(c,t);
    if(!rc&&c==CLOCK_BOOTTIME)t->tv_sec+=simulated_suspend.load();
    return rc;
}
extern "C" int __real_posix_spawn(pid_t*,const char*,const posix_spawn_file_actions_t*,
 const posix_spawnattr_t*,char*const[],char*const[]);
extern "C" int __wrap_posix_spawn(pid_t* pid,const char* path,const posix_spawn_file_actions_t* f,
 const posix_spawnattr_t* attrs,char*const argv[],char*const env[]){
    check(!std::strcmp(path,"/usr/bin/systemd-inhibit")
       &&!std::strcmp(argv[1],"--what=sleep:shutdown")&&!std::strcmp(argv[2],"--mode=block")
       &&!std::strcmp(argv[6],"/usr/bin/cat")&&!argv[7],"only fixed blocking logind command, with no secrets");
    const char* programs="/proc/self/exe";
    char execname[]="power-guard-tests", keeper[]="--keeper", role[]={static_cast<char>('0'+mode),0};
    char* args[]={execname,keeper,role,nullptr};
    const int result=__real_posix_spawn(pid,programs,f,attrs,args,env);
    if(!result)keeper_pid=*pid;
    return result;
}
int main(int argc,char** argv){
    if(argc==3&&!std::strcmp(argv[1],"--keeper")){
        if(argv[2][0]=='1')return 3;
        if(fcntl(99,F_GETFD)!=-1) return 6;
        char value=0;if(read(0,&value,1)!=1)return 4;
        if(argv[2][0]=='2')value='X';
        if(write(1,&value,1)!=1)return 5;
        while(read(0,&value,1)>0){}
        return 0;
    }
    try {
        int token=open("/dev/null",O_RDONLY);
        check(token>=0 && dup2(token,99)==99,"synthetic inherited descriptor");
        if(token!=99)close(token);
        std::atomic<bool> cancel{false};
        {cifra::power::Guard g(cancel);check(!cancel,"matching handshake starts normal guard");
         check(kill(keeper_pid,0)==0,"keeper stays live during operation");}
        check(waitpid(keeper_pid,nullptr,WNOHANG)==-1,"keeper reaped after operation");
        {cifra::power::Guard g(cancel);check(kill(keeper_pid,SIGTERM)==0,"simulate inhibitor loss");
         wait_cancel(cancel);check(cancel,"loss cancels active operation");}
        cancel=false;
        {cifra::power::Guard g(cancel);simulated_suspend=1;
         wait_cancel(cancel);check(cancel,"suspend gap cancels active operation");}
        simulated_suspend=0;cancel=false;
        for(auto m:{Deny,Wrong}){
            mode=m;bool refused=false;
            try{cifra::power::Guard g(cancel);}catch(const std::runtime_error&){refused=true;}
            check(refused,"invalid inhibitor handshake refuses admission");
        }
        std::printf("PASS %u power-guard checks with mocked logind/suspend\n",checks);
        return 0;
    }catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}
}
