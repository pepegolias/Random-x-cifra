// Test of application-owned temporary stages on an ordinary test mount.
#include "pending_file.hpp"
#include <array>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <unistd.h>

namespace {
unsigned writes,syncs,checks;
bool rng_unavailable;
const std::array<uint8_t,4> original{{0x21,0x32,0x43,0x54}};
const std::array<uint8_t,4> zero{};
void check(bool ok,const char* label) {
    if(!ok){std::fprintf(stderr,"FAIL %s\n",label);std::exit(1);}
    ++checks;
}
std::string stage(const std::string& dir,const std::string& prefix) {
    DIR* d=opendir(dir.c_str());
    check(d!=nullptr,"list fixture directory");
    std::string found;
    while(auto* e=readdir(d)) {
        const std::string n=e->d_name;
        if(n.compare(0,prefix.size(),prefix)==0) {check(found.empty(),"one stage");found=dir+"/"+n;}
    }
    closedir(d);
    check(!found.empty(),"stage exists");
    return found;
}
bool same(int fd,const std::array<uint8_t,4>& expected) {
    std::array<uint8_t,4> got{};
    return pread(fd,got.data(),got.size(),0)==static_cast<ssize_t>(got.size()) && got==expected;
}
void reset(){writes=syncs=0;rng_unavailable=false;}
}
extern "C" ssize_t __real_pwrite(int,const void*,size_t,off_t);
extern "C" ssize_t __wrap_pwrite(int fd,const void* p,size_t n,off_t at) {
    ++writes;
    check(n==original.size() && at==0,"write only extent originally created");
    return __real_pwrite(fd,p,n,at);
}
extern "C" int __real_fdatasync(int);
extern "C" int __wrap_fdatasync(int fd) { ++syncs; return __real_fdatasync(fd); }
extern "C" ssize_t __wrap_getrandom(void* p,size_t n,unsigned) {
    if(rng_unavailable){errno=EAGAIN;return -1;}
    std::memset(p,0x75,n);
    return static_cast<ssize_t>(n);
}
int main() {
    char pattern[]="/tmp/rxc-transient-test.XXXXXX";
    const char* root=mkdtemp(pattern);
    check(root!=nullptr,"test directory");
    const std::string dir(root);
    int inspect=-1;
    reset();
    {
        cifra::output::PendingFile f(dir+"/discard",original.data(),original.size());
        inspect=open(stage(dir,"discard.tmp.").c_str(),O_RDONLY|O_CLOEXEC);
        check(inspect>=0 && same(inspect,original),"unpublished fixture created");
    }
    check(same(inspect,zero) && writes==2 && syncs==2,"random then zeros before unlink");
    close(inspect);
    reset();rng_unavailable=true;
    {
        cifra::output::PendingFile f(dir+"/no-random",original.data(),original.size());
        inspect=open(stage(dir,"no-random.tmp.").c_str(),O_RDONLY|O_CLOEXEC);
    }
    check(same(inspect,zero) && writes==1 && syncs==1,"zero phase attempted even when RNG fails");
    close(inspect);
    reset();
    {
        cifra::output::PendingFile f(dir+"/published",original.data(),original.size());
        f.publish();
        inspect=open((dir+"/published").c_str(),O_RDONLY|O_CLOEXEC);
        check(inspect>=0,"external reader after publication");
    }
    check(same(inspect,original) && !writes && !syncs,"published inode is not overwritten on rollback");
    close(inspect);
    reset();
    const auto alias=dir+"/alias";
    {
        cifra::output::PendingFile f(dir+"/linked",original.data(),original.size());
        check(link(stage(dir,"linked.tmp.").c_str(),alias.c_str())==0,"additional hardlink");
    }
    inspect=open(alias.c_str(),O_RDONLY|O_CLOEXEC);
    check(inspect>=0 && same(inspect,original) && !writes,"never overwrite a stage with another link");
    close(inspect);check(unlink(alias.c_str())==0,"remove test extra link");
    reset();
    {
        cifra::output::PendingFile f(dir+"/kept",original.data(),original.size());
        f.publish();f.retain();
    }
    inspect=open((dir+"/kept").c_str(),O_RDONLY|O_CLOEXEC);
    check(inspect>=0 && same(inspect,original) && !writes,"retained output is unchanged");
    close(inspect);check(unlink((dir+"/kept").c_str())==0,"remove test retained file");
    reset();
    bool partial=false;
    try {
        int calls=0;
        cifra::output::PendingFile f(dir+"/interrupt",original.data(),original.size(),[&]{
            if(++calls==3)throw std::runtime_error("fixture cancellation after a write");
        });
    } catch(const std::runtime_error&) {partial=true;}
    check(partial && writes==2 && syncs==2,"constructor cancellation cleans bytes already written");
    check(rmdir(dir.c_str())==0,"no leftover staged paths");
    std::printf("PASS %u checks: owned transient cleanup\n",checks);
}
