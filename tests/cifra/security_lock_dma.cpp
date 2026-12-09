// Actual Lock implementation, mutex and flock. No live keyring or user secrets.
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdlib>
#include <dirent.h>
#include <iostream>
#include <thread>
#include <signal.h>
#include <sys/wait.h>
#include "../../cifra/security.cpp"
namespace fixture {
std::string path;
std::atomic<unsigned> polls{0},sleeps{0},live{0};
unsigned checks=0,scenarios=0,fail_poll=0,fail_sleep=0,flocks=0;
unsigned creates=0,revokes=0,unlinks=0,permissions=0;
bool active=false,fail_after_create=false,permission_error=false,created=false,interrupt_sleep=false;
struct Event:std::exception{};
void require(bool ok,const char* why){++checks;if(!ok)throw std::runtime_error(why);}
void reset(){polls=sleeps=0;fail_poll=fail_sleep=flocks=creates=revokes=unlinks=permissions=0;
    active=true;fail_after_create=permission_error=created=interrupt_sleep=false;}
}
namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){++fixture::live;}
DmaWatch::~DmaWatch()noexcept{--fixture::live;}
void DmaWatch::check(){
    unsigned count=++fixture::polls;errno=EDOM;
    if((fixture::fail_poll&&count==fixture::fail_poll)||
       (fixture::fail_sleep&&fixture::sleeps>=fixture::fail_sleep)||
       (fixture::fail_after_create&&fixture::created))throw fixture::Event();
}
}
extern "C" {
int __real_open(const char*,int,...);
int __wrap_open(const char* path,int flags,...){
    mode_t mode=0;if(flags&O_CREAT){va_list ap;va_start(ap,flags);mode=va_arg(ap,int);va_end(ap);}
    if(std::strncmp(path,"/tmp/rxc15-state-",17)==0)path=fixture::path.c_str();
    return __real_open(path,flags,mode);
}
int __real_flock(int,int);
int __wrap_flock(int fd,int operation){if(fixture::active){++fixture::flocks;fixture::require(operation&LOCK_NB,"no blocking production flock");}return __real_flock(fd,operation);}
int __real_nanosleep(const timespec*,timespec*);
int __wrap_nanosleep(const timespec* delay,timespec* remaining){
    if(fixture::active){unsigned n=++fixture::sleeps;fixture::require(delay->tv_sec==0&&delay->tv_nsec<=50000000,"bounded requested security-lock pause");
        if(fixture::interrupt_sleep&&n==1){errno=EINTR;return -1;}}
    return __real_nanosleep(delay,remaining);
}
long __wrap_syscall(long number,...){
    va_list ap;va_start(ap,number);
    if(number==SYS_add_key){++fixture::creates;fixture::created=true;va_end(ap);return 42;}
    if(number==SYS_keyctl){
        long command=va_arg(ap,long);va_end(ap);
        if(command==KEYCTL_REVOKE){++fixture::revokes;return 0;}
        if(command==KEYCTL_UNLINK){++fixture::unlinks;return 0;}
        if(command==KEYCTL_SETPERM){++fixture::permissions;if(fixture::permission_error){errno=EPERM;return -1;}return 0;}
        errno=ENOKEY;return -1;
    }
    va_end(ap);errno=ENOSYS;return -1;
}
}
namespace {
unsigned descriptors(){unsigned n=0;DIR* d=opendir("/proc/self/fd");if(!d)throw std::runtime_error("fd inventory");while(auto e=readdir(d))if(e->d_name[0]!='.')++n;closedir(d);return n;}
struct Directory {
    std::string path;
    Directory(){char s[]="/tmp/rx-security-lock-dma-XXXXXX";auto p=mkdtemp(s);if(!p)throw std::runtime_error("mkdtemp");path=p;fixture::path=path+"/lock";}
    ~Directory(){unlink(fixture::path.c_str());rmdir(path.c_str());}
};
void constructor_boundaries(){
    using namespace fixture;reset();{cifra::Lock lock;}unsigned baseline=polls;
    require(live==0,"healthy lock monitor released");
    for(unsigned at=1;at<=baseline;++at){
        unsigned before=descriptors();reset();fail_poll=at;bool caught=false;
        try{cifra::Lock lock;}catch(const Event&){caught=true;}
        require(caught,"every lock acquisition check can abort");require(descriptors()==before,"constructor exceptions close fd");
        require(live==0,"constructor exception destroys monitor");
        require(cifra::state_mutex.try_lock(),"constructor exception releases mutex");cifra::state_mutex.unlock();++scenarios;
    }
}
void mutex_wait(){
    using namespace fixture;reset();std::atomic<bool> ready{false},release{false};
    std::thread holder([&](){std::lock_guard<std::mutex> guard(cifra::state_mutex);ready=true;while(!release)std::this_thread::yield();});
    while(!ready)std::this_thread::yield();
    fail_sleep=3;interrupt_sleep=true;bool caught=false;
    auto start=std::chrono::steady_clock::now();
    try{cifra::Lock lock;}catch(const Event&){caught=true;}
    release=true;holder.join();
    require(caught&&sleeps>=3,"observer aborts while in-process mutex held");
    require(flocks==0,"no file lock while local mutex unavailable");
    require(live==0,"mutex abort destroys monitor");
    require(std::chrono::steady_clock::now()-start<std::chrono::seconds(2),"mutex abort not dependent on holder release");
    ++scenarios;
}
void process_wait(){
    using namespace fixture;active=false;int ready[2],release[2];require(!pipe(ready)&&!pipe(release),"process pipes");
    pid_t child=fork();require(child>=0,"fork");
    if(!child){close(ready[0]);close(release[1]);int fd=__real_open(path.c_str(),O_RDWR|O_CLOEXEC);char b=1;
        if(fd<0||__real_flock(fd,LOCK_EX))_exit(3);if(write(ready[1],&b,1)!=1)_exit(4);
        if(read(release[0],&b,1)!=1)_exit(5);close(fd);_exit(0);}
    close(ready[1]);close(release[0]);char b=0;require(read(ready[0],&b,1)==1,"child holds lock");close(ready[0]);
    unsigned before=descriptors();reset();fail_sleep=3;bool caught=false;
    try{cifra::Lock lock;}catch(const Event&){caught=true;}
    active=false;require(caught&&flocks>=3,"observer aborts waiting on cross-process lock");require(descriptors()==before,"cross-process abort closes fd");
    b=1;require(write(release[1],&b,1)==1,"release process");close(release[1]);int status=0;
    require(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0,"child exited");
    reset();{cifra::Lock lock;}require(live==0,"next operation can reacquire both locks");++scenarios;
}
void key_cleanup(){
    using namespace fixture;unsigned char synthetic[4]={1,2,3,4};
    for(unsigned mode=0;mode<3;++mode){reset();{
        cifra::Lock lock;fail_after_create=mode==1;permission_error=mode==2;bool caught=false;long id=-1;
        try{id=cifra::create_key(lock,"synthetic-fixture",synthetic,sizeof(synthetic));}catch(const std::exception&){caught=true;}
        require(caught==(mode!=0),"key admission injected outcome");
        require(creates==1,"exactly one add_key");
        if(mode){require(revokes==1&&unlinks==1,"rollback revokes/unlinks despite failed observer");
            require(permissions==(mode==1?0:1),"no unobserved extra permission mutation");}
        else{require(id==42&&permissions==1&&revokes==0&&unlinks==0,"healthy key returned after permission check");}
    }require(live==0,"key cleanup destroys monitor");++scenarios;}
    reset();{cifra::Lock lock;errno=0;require(cifra::lookup(lock,"synthetic-missing")==-1&&errno==ENOKEY,"syscall errno retained across observer");}++scenarios;
}
}
int main(){alarm(15);try{Directory dir;constructor_boundaries();mutex_wait();process_wait();key_cleanup();
    std::cout<<"RESULT checks="<<fixture::checks<<" scenarios="<<fixture::scenarios<<" real_mutex=true real_process_flock=true keyctl_fixture=true physical_DMA=false\n";return 0;
}catch(const std::exception& e){fixture::active=false;std::cerr<<"FAIL "<<e.what()<<" checks="<<fixture::checks<<"\n";return 1;}}
