// Real journal/filesystem/process regression. Memory policy is isolated by
// linker-only test wrappers: no production bypass and no hardware-DMA claim.
#ifndef RX_JOURNAL_HEADER
#define RX_JOURNAL_HEADER "iv_journal.hpp"
#endif
#include RX_JOURNAL_HEADER
#include <cstdlib>
#include <iostream>
#include <fstream>
#include <set>
#include <sys/wait.h>
#include <signal.h>

namespace {
using Observer = std::function<void()>;
#ifdef RX_JOURNAL_LEGACY
constexpr size_t record_size=cifra::IV_ASSIGNMENT_SIZE+4;
#else
constexpr size_t record_size=36;
#endif
int passed=0;
bool inject_partial=false, partial_written=false, track_sync=false;
unsigned sync_count=0, read_count=0;
bool completed_append=false;
size_t max_read=0;

void require(bool ok,const char* what){if(!ok)throw std::runtime_error(what);}
void success(const char* what){++passed;std::cout<<"PASS "<<what<<'\n';}
uint32_t reserve(const std::string& path,const cifra::IvAssignment& a,const Observer& check){
#ifdef RX_JOURNAL_LEGACY
    // Exact historical CLI call pattern: check once, then unobserved journal.
    if(check)check();return cifra::reserve_sequence(path,a);
#else
    return cifra::reserve_sequence(path,a,check);
#endif
}
std::vector<uint8_t> contents(const std::string& path){
    std::ifstream in(path,std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(in),{});
}
void seed(const std::string& path,const cifra::IvAssignment& a,unsigned count){
    const auto identity=a.serialize();
    std::ofstream out(path,std::ios::binary|std::ios::trunc);
#ifdef RX_JOURNAL_LEGACY
    out.write("RXIVLG11",8);
    const auto& id=identity;
#else
    out.write("RXIVLG12",8);
    const auto id=cifra::iv_journal_detail::digest(identity);
#endif
    for(unsigned i=0;i<count;++i){
        out.write(reinterpret_cast<const char*>(id.data()),id.size());
        uint8_t n[4];for(unsigned j=0;j<4;++j)n[j]=uint8_t(i>>(8*j));
        out.write(reinterpret_cast<const char*>(n),sizeof(n));
    }
    require(bool(out),"fixture journal write failed");
}
template<class F> void must_throw(F f,const char* message){
    bool threw=false;try{f();}catch(const std::exception&){threw=true;}
    require(threw,message);
}
struct Temp {
    std::string path;
    Temp(){char n[]="/tmp/rxc-journal-dma-XXXXXX";auto p=mkdtemp(n);require(p,"mkdtemp");path=p;}
    ~Temp(){
        // All tests create only named files in this private directory.
        for(const auto& n:{"lock","before","commit","partial","scan","parallel","normal","malformed","legacy","migrated","invalid-legacy","migrated-invalid","cancelled","legacy-link"})
            unlink((path+"/"+n).c_str());
        rmdir(path.c_str());
    }
};
void lock_cancel(const std::string& path,const cifra::IvAssignment& a){
    seed(path,a,1);const auto before=contents(path);
    int ready[2];require(pipe(ready)==0,"ready pipe");
    const pid_t child=fork();require(child>=0,"fork holder");
    if(child==0){
        close(ready[0]);int fd=open(path.c_str(),O_RDWR|O_CLOEXEC);
        if(fd<0||flock(fd,LOCK_EX))_exit(2);
        const char token='R';if(write(ready[1],&token,1)!=1)_exit(3);close(ready[1]);
        usleep(1800000);close(fd);_exit(0);
    }
    close(ready[1]);char token=0;const auto n=read(ready[0],&token,1);close(ready[0]);
    require(n==1&&token=='R',"holder acquired lock");
    const auto start=std::chrono::steady_clock::now();
    bool cancelled=false;
    try{reserve(path,a,[&](){
        if(std::chrono::steady_clock::now()-start>=std::chrono::milliseconds(120))
            throw std::runtime_error("synthetic DMA revocation");
    });}catch(const std::exception&){cancelled=true;}
    const auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count();
    int status=0;waitpid(child,&status,0);
    require(WIFEXITED(status)&&WEXITSTATUS(status)==0,"holder status");
    require(cancelled&&elapsed<900,"DMA observer did not cancel while another process held journal lock");
    require(contents(path)==before,"lock cancellation mutated journal");
    require(cifra::reserve_sequence(path,a)==1,"lock released after cancellation");
    success("lock contention cancels before holder unlocks; no consumed IV");
}
void lock_timeout(const std::string& path,const cifra::IvAssignment& a){
    seed(path,a,1);const auto before=contents(path);
    int ready[2];require(pipe(ready)==0,"timeout pipe");
    const pid_t child=fork();require(child>=0,"timeout fork");
    if(child==0){
        close(ready[0]);int fd=open(path.c_str(),O_RDWR|O_CLOEXEC);
        if(fd<0||flock(fd,LOCK_EX))_exit(2);
        const char token='R';if(write(ready[1],&token,1)!=1)_exit(3);close(ready[1]);
        // Own child only; parent terminates it after verifying the deadline.
        sleep(35);close(fd);_exit(0);
    }
    close(ready[1]);char token=0;const auto n=read(ready[0],&token,1);close(ready[0]);
    require(n==1&&token=='R',"timeout holder acquired lock");
    const auto start=std::chrono::steady_clock::now();bool timed_out=false;
    try{reserve(path,a,[]{});}catch(const std::runtime_error& e){timed_out=std::string(e.what()).find("Tempo limite")!=std::string::npos;}
    const auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count();
    kill(child,SIGTERM);int status;waitpid(child,&status,0);
    require(timed_out&&elapsed>=29000&&elapsed<33000,"journal wait did not honor 30 second deadline");
    require(contents(path)==before,"deadline consumed IV or mutated journal");
    require(cifra::reserve_sequence(path,a)==1,"deadline leaked lock or consumed counter");
    success("real contended lock reaches finite 30 second deadline without mutation");
}
#ifndef RX_JOURNAL_LEGACY
void migration(const std::string& root,const cifra::IvAssignment& a) {
    const auto old=root+"/legacy", fresh=root+"/migrated", invalid=root+"/invalid-legacy";
    const auto old_link=root+"/legacy-link", rejected=root+"/migrated-invalid";
    const auto cancelled=root+"/cancelled";
    auto other=a;other.user=2;const auto a_bytes=a.serialize(),b_bytes=other.serialize();
    auto put=[](std::ofstream& out,const cifra::Bytes& identity,uint8_t seq) {
        out.write(reinterpret_cast<const char*>(identity.data()),identity.size());
        const char count[]={char(seq),0,0,0};out.write(count,4);
    };
    {std::ofstream out(old,std::ios::binary);out.write("RXIVLG11",8);
     put(out,a_bytes,0);put(out,b_bytes,0);put(out,a_bytes,1);}
    const auto original=contents(old);
    must_throw([&](){reserve(old,a,[]{});},"legacy journal still used directly");
    require(contents(old)==original,"legacy journal mutated on refusal");
    must_throw([&](){cifra::migrate_iv_journal(old,old);},"migration accepted same path");
    require(symlink(old.c_str(),old_link.c_str())==0,"legacy symlink fixture");
    must_throw([&](){cifra::migrate_iv_journal(old_link,fresh);},"migration accepted symlink input");
    require(access(fresh.c_str(),F_OK)!=0,"symlink input published a journal");
    must_throw([&](){cifra::migrate_iv_journal(old,cancelled,[](){throw std::runtime_error("cancel");});},"migration ignored cancellation");
    require(access(cancelled.c_str(),F_OK)!=0,"cancelled migration published a journal");
    cifra::migrate_iv_journal(old,fresh);
    auto bytes=contents(fresh);
    require(bytes.size()==8+3*record_size&&std::memcmp(bytes.data(),"RXIVLG12",8)==0,"migration layout");
    // Independent SHA-256 test vector for the exact 1044-byte synthetic assignment.
    const uint8_t expected[]={0xaa,0x12,0xd3,0x33,0x53,0x5d,0xff,0x7e,0x15,0xed,0xd0,0xfb,0xb7,0xdd,0x04,0x03,0x6f,0x5c,0x28,0x56,0x88,0x26,0xa9,0x07,0xb5,0xa6,0x27,0xbb,0x77,0x13,0x4c,0x13};
    require(std::memcmp(bytes.data()+8,expected,32)==0,"migration stores SHA-256 of assignment");
    require(std::search(bytes.begin(),bytes.end(),a_bytes.begin()+20,a_bytes.end())==bytes.end(),"no raw base IV in migrated journal");
    struct stat st{};
    require(!stat(fresh.c_str(),&st)&&(st.st_mode&0777)==0600,"migrated mode 0600");
    must_throw([&](){cifra::migrate_iv_journal(old,fresh);},"migration replaced existing journal");
    require(contents(fresh)==bytes&&contents(old)==original,"migration changed its source or replaced its destination");
    require(reserve(fresh,a,[]{})==2&&reserve(fresh,other,[]{})==1,"both sequences preserved");
    for(bool incomplete:{false,true}) {
        {std::ofstream out(invalid,std::ios::binary|std::ios::trunc);
         out.write("RXIVLG11",8);put(out,a_bytes,0);put(out,b_bytes,5);if(incomplete)out.put('x');}
        must_throw([&](){cifra::migrate_iv_journal(invalid,rejected);},"invalid legacy sequence or record accepted");
        require(access(rejected.c_str(),F_OK)!=0,"invalid legacy state published");
    }
    success("offline migration preserves two histories, publishes only SHA-256, rejects corrupted/linked states");
}
#endif
void all_tests(const std::string& root,const cifra::IvAssignment& a){
#ifndef RX_JOURNAL_LEGACY
    migration(root,a);
#endif
    const auto normal=root+"/normal";
    require(cifra::reserve_sequence(normal,a)==0,"first legacy-signature reservation");
    require(reserve(normal,a,[]{})==1,"second observed reservation");
    auto other=a;other.user=2;
    require(reserve(normal,other,[]{})==0,"separate assignment counter");
    require(reserve(normal,a,[]{})==2,"original assignment continuation");
    success("reservation API and independent assignment counters work");

    const auto before=root+"/before";
    must_throw([&](){reserve(before,a,[](){throw std::runtime_error("cancel");});},"initial observer not applied");
    require(access(before.c_str(),F_OK)!=0,"initial cancellation created journal");
    success("initial cancellation precedes filesystem side effects");

    lock_cancel(root+"/lock",a);

    const auto commit=root+"/commit";seed(commit,a,1);
    track_sync=true;sync_count=0;
    must_throw([&](){reserve(commit,a,[](){if(sync_count>=2)throw std::runtime_error("cancel after durable commit");});},"post-commit cancellation not observed");
    track_sync=false;
    require(contents(commit).size()==8+2*record_size,"post-commit cancellation rolled back reservation");
    require(cifra::reserve_sequence(commit,a)==2,"committed cancelled IV was reused");
    success("post-commit cancellation consumes counter; next process cannot reuse it");

    seed(commit,a,1);
    completed_append=false;
    track_sync=true;
    sync_count=0;
    must_throw([&](){
        reserve(commit,a,[](){
            if(completed_append)throw std::runtime_error("cancel immediately after append");
        });
    },"append cancellation not reported");
    track_sync=false;
    require(sync_count==2,"file and directory must be synchronized after a full append");
    require(cifra::reserve_sequence(commit,a)==2,"fully appended reservation reused");
    success("cancellation after final write preserves both sync operations");

    const auto partial=root+"/partial";seed(partial,a,1);
    inject_partial=true;partial_written=false;
    must_throw([&](){reserve(partial,a,[](){if(partial_written)throw std::runtime_error("cancel after short append");});},"partial append cancellation not observed");
    inject_partial=false;
    const auto poisoned=contents(partial);
    require(poisoned.size()==8+record_size+7,"partial append was rolled back or completed after cancellation");
    must_throw([&](){cifra::reserve_sequence(partial,a);},"partial journal incorrectly reused");
    require(contents(partial)==poisoned,"invalid journal silently repaired/reset");
    success("partial append remains fail-closed; no truncation/reset or IV reuse");

    const auto scan=root+"/scan";seed(scan,a,3700);
    const auto scan_before=contents(scan);read_count=0;max_read=0;unsigned checks_after_read=0;
    must_throw([&](){reserve(scan,a,[&](){if(read_count&&++checks_after_read==12)throw std::runtime_error("cancel scan");});},"scan cancellation not observed");
    require(read_count>=3&&max_read<=65536,"journal reads not bounded into observed chunks");
    require(contents(scan)==scan_before,"scan cancellation appended record");
    require(cifra::reserve_sequence(scan,a)==3700,"scan lock or counter not restored");
    success("scan/reads observe cancellation without appending; lock released");

    const auto malformed=root+"/malformed";seed(malformed,a,1);
    {std::ofstream f(malformed,std::ios::binary|std::ios::app);f.put('x');}
    const auto invalid=contents(malformed);
    must_throw([&](){reserve(malformed,a,[]{});},"invalid journal accepted");
    require(contents(malformed)==invalid,"invalid journal modified");
    success("truncated journal remains rejected and unmodified");

    const auto parallel=root+"/parallel";
    int channel[2];require(pipe(channel)==0,"parallel pipe");std::vector<pid_t> children;
    for(unsigned i=0;i<8;++i){
        const auto child=fork();require(child>=0,"parallel fork");
        if(child==0){
            close(channel[0]);
            try{uint32_t n=reserve(parallel,a,[]{});if(write(channel[1],&n,sizeof(n))!=sizeof(n))_exit(2);_exit(0);}
            catch(...){_exit(3);}
        }
        children.push_back(child);
    }
    close(channel[1]);std::set<uint32_t> numbers;
    for(unsigned i=0;i<8;++i){uint32_t n=999;require(read(channel[0],&n,sizeof(n))==sizeof(n),"parallel result");numbers.insert(n);}
    close(channel[0]);
    for(auto child:children){int s;waitpid(child,&s,0);require(WIFEXITED(s)&&WEXITSTATUS(s)==0,"parallel child failed");}
    require(numbers.size()==8&&*numbers.begin()==0&&*numbers.rbegin()==7,"duplicate or skipped concurrent IV");
    require(cifra::reserve_sequence(parallel,a)==8,"parallel continuation");
    success("eight processes on fresh journal get distinct contiguous reservations");
}
}

// Test-only storage substitutes; actual serializer/parser and all journal
// filesystem operations remain production code. These do not test MEMLOCK,
// erasure, physical DMA isolation or the KDF.
extern "C" {
int __wrap_rx_security_init(){return 0;}
const char* __wrap_rx_security_error(){return "test allocator";}
void* __wrap_rx_secure_alloc(size_t n){return std::calloc(n?n:1,1);}
void __wrap_rx_secure_free(void* p){std::free(p);}
int __wrap_rx_secure_protect(void*,size_t){return 0;}
void __wrap_rx_secure_wipe(void* p,size_t n){explicit_bzero(p,n);}
ssize_t __real_pread(int,void*,size_t,off_t);
ssize_t __wrap_pread(int fd,void* p,size_t n,off_t at){++read_count;max_read=std::max(max_read,n);return __real_pread(fd,p,n,at);}
ssize_t __real_pwrite(int,const void*,size_t,off_t);
ssize_t __wrap_pwrite(int fd,const void* p,size_t n,off_t at){
    if(inject_partial&&!partial_written){const auto result=__real_pwrite(fd,p,std::min(n,size_t(7)),at);if(result>0)partial_written=true;return result;}
    const auto result=__real_pwrite(fd,p,n,at);
    if(result>0 && size_t(result)==n)completed_append=true;
    return result;
}
int __real_fsync(int);
int __wrap_fsync(int fd){const auto result=__real_fsync(fd);if(track_sync&&result==0)++sync_count;return result;}
}
int main(int argc,char** argv){
    try{
        Temp temp;cifra::IvAssignment a;a.day=20261206;a.group=1;a.user=1;
        for(size_t i=0;i<a.base.size();++i)a.base[i]=uint8_t(i);
        if(argc>1&&std::string(argv[1])=="lock-cancel")lock_cancel(temp.path+"/lock",a);
        else if(argc>1&&std::string(argv[1])=="lock-timeout")lock_timeout(temp.path+"/lock",a);
        else all_tests(temp.path,a);
        std::cout<<"Journal scenarios passed: "<<passed<<'\n';return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}
}
