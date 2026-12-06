// Actual x86 compiler storage + kernel mmap/mprotect + production CSPRNG/zero
// wipe. Only memory-admission checks are replaced in this isolated fixture.
#include "jit_compiler_x86.hpp"
#include "virtual_memory.h"
#include "direct_syscalls.h"
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <cerrno>
#include <csignal>
namespace {
unsigned checks=0,scenarios=0,protects=0;int fail_protect=0;
bool zero_before_revoke=false;
void require(bool p,const char* m){++checks;if(!p){std::fprintf(stderr,"FAIL %s\n",m);std::exit(1);}}
std::string permissions(const void* p){std::ifstream in("/proc/self/maps");std::string line;const auto a=reinterpret_cast<uintptr_t>(p);while(std::getline(in,line)){unsigned long lo=0,hi=0;char perm[5]={};if(std::sscanf(line.c_str(),"%lx-%lx %4s",&lo,&hi,perm)==3&&a>=lo&&a<hi)return perm;}return {};}
bool zero(const void* p,size_t n){const unsigned char* b=static_cast<const unsigned char*>(p);for(size_t i=0;i<n;++i)if(b[i])return false;return true;}
template<class F> int child(F action){pid_t p=fork();require(p>=0,"fork");if(!p){rlimit lim{0,0};setrlimit(RLIMIT_CORE,&lim);action();_exit(0);}int s;require(waitpid(p,&s,0)==p,"waitpid");return s;}
}
extern "C" int __wrap_rx_security_init(){return 0;}
extern "C" int __wrap_rx_secure_protect(void*,size_t){return 0;}
extern "C" int __real_rx_direct_mprotect(void*,size_t,int);
extern "C" int __wrap_rx_direct_mprotect(void* p,size_t n,int prot){++protects;if(fail_protect&&protects==unsigned(fail_protect)){errno=EACCES;return -1;}if(prot==PROT_NONE)zero_before_revoke=zero(p,n);return __real_rx_direct_mprotect(p,n,prot);}
int main(){
 for(int initial=0;initial<3;++initial){++scenarios;void* saved=nullptr;{
  randomx::JitCompilerX86 compiler;saved=compiler.getCode();const size_t n=compiler.getCodeSize();require(n>0,"compiler size");std::memset(saved,0xa5,n);
  if(initial==1)compiler.enableExecution();if(initial==2)compiler.enableAll();
  protects=0;zero_before_revoke=false;compiler.invalidate();
  require(protects==2,"RW then NONE");require(zero_before_revoke,"all bytes zero before revocation");require(permissions(saved).substr(0,3)=="---","kernel inaccessible mapping");
  int s=child([&](){volatile unsigned char v=*static_cast<unsigned char*>(saved);(void)v;});require(WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV,"read rejected by kernel");
  s=child([&](){reinterpret_cast<void(*)()>(saved)();});require(WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV,"execution rejected by kernel");
  s=child([&](){if(mprotect(saved,n,PROT_READ)||!zero(saved,n))_exit(2);});require(WIFEXITED(s)&&WEXITSTATUS(s)==0,"fork copy verifies erased code");
  require(permissions(saved).substr(0,3)=="---","inspection did not reopen parent");
 }
 require(permissions(saved).empty(),"destructor unmaps revoked storage");}
 for(int failure=1;failure<=2;++failure){++scenarios;int s=child([&](){randomx::JitCompilerX86 compiler;compiler.enableExecution();protects=0;fail_protect=failure;compiler.invalidate();_exit(3);});require(WIFEXITED(s)&&WEXITSTATUS(s)==74,"protection failure is fatal");}
 ++scenarios;protects=0;wipeAndRevokePages(nullptr,0);require(protects==0,"empty range has no syscalls");
 std::printf("JIT_REVOKE_RESULT checks=%u scenarios=%u passed=true\n",checks,scenarios);
}
