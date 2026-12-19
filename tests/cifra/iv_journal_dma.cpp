// Actual journal/serialization/filesystem, synthetic non-secret memory.
// Only this executable supplies memory and syscall fault injection.
#include "iv_journal.hpp"
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <dirent.h>
#include <iostream>
#include <thread>
#include <sys/wait.h>
#include <signal.h>

// Test-only memory fixture; the SHA-256 calculation is real libcrypto.
namespace cifra { namespace crypto { void require(){} } }

namespace fixture {
unsigned checks=0,scenarios=0,polls=0,fail_poll=0,flocks=0,sleeps=0,reads=0,writes=0;
size_t max_read=0;
bool active=false,append_done=false;
enum Mode {Normal,Interrupt,Short,PartialFailure,AfterAppend,FsyncFailure};
Mode mode=Normal;
std::atomic<unsigned> allocations{0},frees{0};
void require(bool ok,const char* message){++checks;if(!ok)throw std::runtime_error(message);}
struct Event:std::exception{};
void observe(){
    ++polls;
    // Deliberately clobber errno: the production wrapper must retain the
    // syscall's errno across callbacks rather than mistake our errno for it.
    errno=EDOM;
    if((fail_poll&&polls==fail_poll)||(mode==AfterAppend&&append_done))throw Event();
}
void reset(Mode m=Normal,unsigned at=0){
    polls=flocks=sleeps=reads=writes=0;max_read=0;fail_poll=at;mode=m;append_done=false;active=true;
}
}
extern "C" {
int rx_security_init(){return 0;}
const char* rx_security_error(){return "test-only memory";}
int rx_secure_protect(void*,size_t){return 0;}
void rx_secure_wipe(void* p,size_t n){volatile unsigned char* q=(volatile unsigned char*)p;while(n--)*q++=0;}
void* rx_secure_alloc(size_t n){
    auto p=(size_t*)std::malloc(sizeof(size_t)+(n?n:1));if(!p)return nullptr;
    *p=n;++fixture::allocations;return p+1;
}
void rx_secure_free(void* p){if(p){auto h=(size_t*)p-1;rx_secure_wipe(p,*h);std::free(h);++fixture::frees;}}
int __real_flock(int,int);
int __wrap_flock(int fd,int operation){
    if(fixture::active){++fixture::flocks;fixture::require((operation&LOCK_NB)!=0,"journal never blocks in flock");}
    return __real_flock(fd,operation);
}
int __real_nanosleep(const timespec*,timespec*);
int __wrap_nanosleep(const timespec* delay,timespec* remaining){
    if(fixture::active){++fixture::sleeps;fixture::require(delay->tv_sec==0&&delay->tv_nsec<=50000000,"bounded requested pause");
        if(fixture::mode==fixture::Interrupt&&fixture::sleeps==1){errno=EINTR;return -1;}}
    return __real_nanosleep(delay,remaining);
}
ssize_t __real_pread(int,void*,size_t,off_t);
ssize_t __wrap_pread(int fd,void* p,size_t n,off_t at){
    if(fixture::active){++fixture::reads;fixture::max_read=std::max(fixture::max_read,n);
        if(fixture::mode==fixture::Interrupt&&fixture::reads==1){errno=EINTR;return -1;}
        if(fixture::mode==fixture::Short)n=std::min(n,size_t(19));}
    return __real_pread(fd,p,n,at);
}
ssize_t __real_pwrite(int,const void*,size_t,off_t);
ssize_t __wrap_pwrite(int fd,const void* p,size_t n,off_t at){
    if(fixture::active){++fixture::writes;
        if(fixture::mode==fixture::Interrupt&&fixture::writes==1){errno=EINTR;return -1;}
        if(fixture::mode==fixture::PartialFailure&&fixture::writes>1){errno=EIO;return -1;}
        if(fixture::mode==fixture::Short||fixture::mode==fixture::PartialFailure)n=std::min(n,size_t(19));}
    ssize_t result=__real_pwrite(fd,p,n,at);
    if(fixture::active&&result>0)fixture::append_done=true;
    return result;
}
int __real_fsync(int);
int __wrap_fsync(int fd){
    if(fixture::active&&fixture::mode==fixture::FsyncFailure&&fixture::append_done){errno=EIO;return -1;}
    return __real_fsync(fd);
}
}
namespace {
struct Directory {
    std::string path;
    Directory(){char name[]="/tmp/rx-journal-dma-XXXXXX";auto p=::mkdtemp(name);if(!p)throw std::runtime_error("mkdtemp");path=p;}
    std::vector<std::string> entries()const{
        std::vector<std::string> result;DIR* d=::opendir(path.c_str());if(!d)throw std::runtime_error("opendir");
        while(auto p=::readdir(d)){std::string n=p->d_name;if(n!="."&&n!="..")result.push_back(n);}
        ::closedir(d);return result;
    }
    ~Directory(){for(const auto& n:entries())::unlink((path+"/"+n).c_str());::rmdir(path.c_str());}
};
unsigned descriptors(){unsigned count=0;DIR* d=::opendir("/proc/self/fd");if(!d)throw std::runtime_error("fd inventory");
    while(auto p=::readdir(d))if(p->d_name[0]!='.')++count;::closedir(d);return count;}
cifra::IvAssignment assignment(){cifra::IvAssignment a;a.day=20261206;a.group=7;a.user=11;
    for(size_t i=0;i<a.base.size();++i)a.base[i]=uint8_t(i*19+5);return a;}
off_t length(const std::string& path){struct stat st{};return ::stat(path.c_str(),&st)?-1:st.st_size;}
bool rejected(const std::string& path,const cifra::IvAssignment& a){try{cifra::reserve_sequence(path,a,fixture::observe);return false;}catch(const std::exception&){return true;}}
void healthy(){
    using namespace fixture;Directory d;auto a=assignment();std::string path=d.path+"/journal";reset();
    require(cifra::reserve_sequence(path,a,observe)==0,"first sequence zero");
    const unsigned first_polls=polls;
    require(cifra::reserve_sequence(path,a,observe)==1,"second sequence one");
    require(length(path)==8+2*(cifra::iv_journal_detail::RECORD),"exact hashed journal layout");
    require(d.entries().size()==1,"staging removed");
    require(max_read<=65536,"bounded journal read request");
    active=false;++scenarios;
    for(unsigned at=1;at<=first_polls;++at){
        Directory test;std::string p=test.path+"/journal";unsigned before=descriptors();
        reset(Normal,at);bool caught=false;try{cifra::reserve_sequence(p,a,observe);}catch(const Event&){caught=true;}
        active=false;require(caught,"each creation callback exception propagates");require(descriptors()==before,"callback failure closes descriptors");
        for(const auto& entry:test.entries())require(entry=="journal","callback failure removes staging file");
        off_t size=length(p);require(size==-1||size==8||size==8+cifra::iv_journal_detail::RECORD,"callback preserves absent/header/whole-record journal");
        reset();const uint32_t expected=size==8+cifra::iv_journal_detail::RECORD?1:0;
        require(cifra::reserve_sequence(p,a,observe)==expected,"completed reservation never reused after cancellation");
        active=false;++scenarios;
    }
    for(Mode mode:{Interrupt,Short,AfterAppend,FsyncFailure,PartialFailure}){
        Directory test;std::string p=test.path+"/journal";reset();require(cifra::reserve_sequence(p,a,observe)==0,"seed reservation");
        reset(mode);bool caught=false;try{require(cifra::reserve_sequence(p,a,observe)==1,"continuation sequence");}catch(const Event&){caught=true;}catch(const std::runtime_error&){caught=true;}
        require(caught==(mode==AfterAppend||mode==FsyncFailure||mode==PartialFailure),"expected injected outcome");
        reset();
        if(mode==PartialFailure)require(rejected(p,a),"partial appended record fails closed");
        else require(cifra::reserve_sequence(p,a,observe)==2,"no reuse after complete reservation or abort");
        active=false;++scenarios;
    }
    // More than one read chunk, with actual distinct sequential reservations.
    Directory large;auto path2=large.path+"/journal";reset();
    for(unsigned i=0;i<1821;++i)require(cifra::reserve_sequence(path2,a,observe)==i,"large journal monotonic sequence");
    reset();require(cifra::reserve_sequence(path2,a,observe)==1821,"large journal traversal");
    require(reads>=2&&max_read<=65536,"large journal uses bounded I/O chunks");
    active=false;++scenarios;
}
void contended(){
    using namespace fixture;Directory d;auto a=assignment();auto path=d.path+"/journal";reset();
    require(cifra::reserve_sequence(path,a,observe)==0,"seed locked journal");active=false;
    int ready[2],release[2];require(!pipe(ready)&&!pipe(release),"child communication");
    pid_t child=fork();require(child>=0,"fork");
    if(!child){close(ready[0]);close(release[1]);int fd=open(path.c_str(),O_RDWR|O_CLOEXEC);char b=1;
        if(fd<0||__real_flock(fd,LOCK_EX))_exit(3);if(write(ready[1],&b,1)!=1)_exit(4);
        if(read(release[0],&b,1)!=1)_exit(5);close(fd);_exit(0);}
    close(ready[1]);close(release[0]);char b=0;require(read(ready[0],&b,1)==1,"child holds real lock");close(ready[0]);
    unsigned before=descriptors();reset(Interrupt);
    bool caught=false;
    auto started=std::chrono::steady_clock::now();
    try{cifra::reserve_sequence(path,a,[&](){observe();if(sleeps>=3)throw Event();});}catch(const Event&){caught=true;}
    active=false;
    require(caught&&flocks>=3&&sleeps>=3,"observer aborts while another process retains lock");
    require(descriptors()==before,"contended abort closes journal fd");
    require(std::chrono::steady_clock::now()-started<std::chrono::seconds(2),"test observer ran without waiting for child unlock");
    require(length(path)==8+cifra::iv_journal_detail::RECORD,"no append while waiting for lock");
    b=1;require(write(release[1],&b,1)==1,"release child");close(release[1]);int status=0;require(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0,"child exit");
    reset();require(cifra::reserve_sequence(path,a,observe)==1,"lock released after cancellation");active=false;++scenarios;
}
}
int main(){::alarm(20);try{healthy();contended();fixture::require(fixture::allocations==fixture::frees,"all synthetic protected buffers released");
    std::cout<<"RESULT checks="<<fixture::checks<<" scenarios="<<fixture::scenarios<<" real_filesystem=true real_process_flock=true synthetic_monitor=true hardware_DMA=false\n";return 0;
}catch(const std::exception& e){fixture::active=false;std::cerr<<"FAIL "<<e.what()<<" checks="<<fixture::checks<<"\n";return 1;}}
