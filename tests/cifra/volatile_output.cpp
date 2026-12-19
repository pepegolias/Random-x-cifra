// Policy fixtures use non-secret bytes. The production binary has no
// test switches; fstatfs substitution is linked only into this executable.
#include "volatile_output.hpp"
#include <array>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using cifra::output::VolatileDestination;
using cifra::output::VolatilePendingFile;
int mode, checks;
void expect(bool ok,const char* name) {
    if(!ok){std::fprintf(stderr,"FAIL %s\n",name);std::exit(1);}
    ++checks;
}
template<class F> void rejects(F f,const char* name) {
    bool rejected=false;
    try { f(); } catch(const cifra::output::VolatileOutputError&) { rejected=true; }
    expect(rejected,name);
}
std::string content(const std::string& path) {
    std::ifstream in(path);
    return {std::istreambuf_iterator<char>(in),std::istreambuf_iterator<char>()};
}
bool exists(const std::string& path) {
    struct stat st{};
    return lstat(path.c_str(),&st)==0;
}
}
extern "C" int __real_fstatfs(int,struct statfs*);
extern "C" int __wrap_fstatfs(int fd,struct statfs* fs) {
    if(!mode)return __real_fstatfs(fd,fs);
    struct stat st{};
    if(fstat(fd,&st))return -1;
    fs->f_type=(mode==2 || (mode==3 && S_ISREG(st.st_mode)))?TMPFS_MAGIC:RAMFS_MAGIC;
    return 0;
}
int main() {
    char pattern[]="/tmp/rxc-volatile-test.XXXXXX";
    const char* root=mkdtemp(pattern);
    expect(root!=nullptr,"test directory");
    const std::string dir(root), ready=dir+"/dest", moved=dir+"/moved";
    expect(mkdir(ready.c_str(),0700)==0,"private destination");
    const std::array<uint8_t,4> data{{'t','e','s','t'}};
    mode=0;
    struct statfs actual{};
    expect(statfs(ready.c_str(),&actual)==0,"read real test mount");
    if(actual.f_type!=RAMFS_MAGIC)
        rejects([&]{VolatileDestination out(ready+"/disk");},"real non-ramfs is refused");
    expect(!exists(ready+"/disk"),"denial creates no file");
    mode=2;
    rejects([&]{VolatileDestination out(ready+"/tmpfs");},"tmpfs is refused even if it could be no-swap");
    mode=3;
    {
        VolatileDestination out(ready+"/invalid-inode");
        rejects([&]{VolatilePendingFile file(out,data.data(),data.size());},
                "file inode must separately pass RAMFS before writing");
        expect(!exists(ready+"/invalid-inode"),"unverified inode is not published");
    }
    mode=1;
    expect(symlink(ready.c_str(),(dir+"/alias").c_str())==0,"directory link fixture");
    rejects([&]{VolatileDestination out(dir+"/alias/secret");},"final parent symlink is rejected");
    expect(unlink((dir+"/alias").c_str())==0,"clean symlink fixture");
    expect(chmod(ready.c_str(),0770)==0,"shared writable fixture");
    rejects([&]{VolatileDestination out(ready+"/shared");},"shared writable directory refused");
    expect(chmod(ready.c_str(),0700)==0,"restore private fixture");
    {
        VolatileDestination out(ready+"/plain");
        expect(rename(ready.c_str(),moved.c_str())==0 && mkdir(ready.c_str(),0700)==0,
               "swap path after check");
        VolatilePendingFile file(out,data.data(),data.size());
        expect(!exists(moved+"/plain"),"destination absent during staging");
        file.publish();file.retain();
    }
    expect(!exists(ready+"/plain") && content(moved+"/plain")=="test","path replacement cannot redirect data");
    struct stat st{};
    expect(stat((moved+"/plain").c_str(),&st)==0 && (st.st_mode&0777)==0600,
           "published mode 0600");
    {
        VolatileDestination out(moved+"/race");
        VolatilePendingFile file(out,data.data(),data.size());
        std::ofstream(moved+"/race")<<"external";
        rejects([&]{file.publish();},"destination appearing after staging is not overwritten");
    }
    expect(content(moved+"/race")=="external","external data remains untouched");
    {
        VolatileDestination out(moved+"/rollback");
        VolatilePendingFile file(out,data.data(),data.size());
        file.publish();
    }
    expect(!exists(moved+"/rollback"),"unretained publication is rolled back");
    expect(unlink((moved+"/plain").c_str())==0 && unlink((moved+"/race").c_str())==0 &&
           rmdir(moved.c_str())==0 && rmdir(ready.c_str())==0 && rmdir(dir.c_str())==0,
           "no named staging files remain");
    std::printf("PASS %d checks: descriptor-rooted volatile output\n",checks);
}
