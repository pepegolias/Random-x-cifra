#include "pending_file.hpp"
#include <dirent.h>
#include <fcntl.h>
#include <climits>
#include <new>
#include <iostream>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace test {
enum Mode {Normal,Alloc,Fchmod,WriteEio,WriteZero,Fsync,CloseError,Eintr,Short,Both,PartialEio};
Mode mode=Normal;
bool active=false,fail_new=false;
int descriptor=-1;
unsigned writes=0,closes=0,eintrs=0,shorts=0,new_failures=0,checks=0,scenarios=0;
char staged[PATH_MAX]={};
void require(bool ok,const char* message){++checks;if(!ok)throw std::logic_error(message);}
}
void* operator new(std::size_t n){if(test::fail_new){test::fail_new=false;++test::new_failures;throw std::bad_alloc();}if(void* p=std::malloc(n?n:1))return p;throw std::bad_alloc();}
void* operator new[](std::size_t n){return ::operator new(n);}
void operator delete(void* p)noexcept{std::free(p);}
void operator delete[](void* p)noexcept{std::free(p);}

extern "C" {
int __real_mkstemp(char*);
int __wrap_mkstemp(char* path){int fd=__real_mkstemp(path);if(test::active&&fd>=0){test::descriptor=fd;std::strncpy(test::staged,path,sizeof(test::staged)-1);test::staged[sizeof(test::staged)-1]=0;if(test::mode==test::Alloc)test::fail_new=true;}return fd;}
int __real_fchmod(int,mode_t);
int __wrap_fchmod(int fd,mode_t m){if(test::active&&fd==test::descriptor&&test::mode==test::Fchmod){errno=EIO;return -1;}return __real_fchmod(fd,m);}
ssize_t __real_write(int,const void*,size_t);
ssize_t __wrap_write(int fd,const void* p,size_t n){
 if(!test::active||fd!=test::descriptor)return __real_write(fd,p,n);
 ++test::writes;
 if(test::mode==test::WriteEio||(test::mode==test::PartialEio&&test::writes>1)){errno=EIO;return -1;}
 if(test::mode==test::WriteZero)return 0;
 if((test::mode==test::Eintr||test::mode==test::Both)&&test::writes==1){++test::eintrs;errno=EINTR;return -1;}
 if(test::mode==test::Short||test::mode==test::Both||test::mode==test::PartialEio){if(n>19){n=19;++test::shorts;}}
 return __real_write(fd,p,n);
}
int __real_fsync(int);
int __wrap_fsync(int fd){if(test::active&&fd==test::descriptor&&test::mode==test::Fsync){errno=EIO;return -1;}return __real_fsync(fd);}
int __real_close(int);
int __wrap_close(int fd){if(test::active&&fd==test::descriptor){++test::closes;int r=__real_close(fd);if(test::mode==test::CloseError){errno=EIO;return -1;}return r;}return __real_close(fd);}
}

namespace {
struct Directory {
 std::string path;
 Directory(){char p[]="/tmp/rx-publication-failures-XXXXXX";char* q=::mkdtemp(p);if(!q)throw std::runtime_error("mkdtemp");path=q;}
 std::vector<std::string> entries()const{std::vector<std::string> result;DIR* d=::opendir(path.c_str());if(!d)throw std::runtime_error("opendir");while(auto* e=::readdir(d)){std::string s=e->d_name;if(s!="."&&s!="..")result.push_back(s);}::closedir(d);return result;}
 ~Directory(){for(const auto& n:entries())::unlink((path+"/"+n).c_str());::rmdir(path.c_str());}
};
bool exists(const std::string& p){struct stat s;return ::lstat(p.c_str(),&s)==0;}
const char* name(test::Mode m){switch(m){case test::Normal:return "normal";case test::Alloc:return "allocation";case test::Fchmod:return "fchmod";case test::WriteEio:return "write-eio";case test::WriteZero:return "write-zero";case test::Fsync:return "fsync";case test::CloseError:return "close";case test::Eintr:return "eintr";case test::Short:return "short";case test::Both:return "eintr-short";case test::PartialEio:return "partial-write-eio";}return "unknown";}
void run(test::Mode mode){
 using namespace test;++scenarios;Directory dir;std::string destination=dir.path+"/public-fixture-output";
 std::vector<uint8_t> data(70013);for(size_t i=0;i<data.size();++i)data[i]=uint8_t((i*37+11)%251);
 test::mode=mode;active=true;fail_new=false;descriptor=-1;writes=closes=eintrs=shorts=new_failures=0;staged[0]=0;
 bool caught=false,bad_alloc=false;unsigned polls=0;
 try{cifra::output::PendingFile f(destination,data.data(),data.size(),[&](){++polls;});f.publish();f.retain();}
 catch(const std::bad_alloc&){caught=bad_alloc=true;}
 catch(const std::runtime_error&){caught=true;}
 active=false;fail_new=false;
 const bool expected=mode==Alloc||mode==Fchmod||mode==WriteEio||mode==WriteZero||mode==Fsync||mode==CloseError||mode==PartialEio;
 require(descriptor>=0,"mkstemp created a real descriptor");errno=0;require(::fcntl(descriptor,F_GETFD)==-1&&errno==EBADF,"staging descriptor closed exactly once");require(closes==1,"one close attempt");
 require(caught==expected,"expected outcome");require(bad_alloc==(mode==Alloc),"allocation exception distinguished");
 if(mode==Alloc){require(new_failures==1,"next allocation failed after mkstemp");require(writes==0,"allocation failure before writes");}
 if(mode==Eintr||mode==Both)require(eintrs==1&&writes>1,"EINTR retried");
 if(mode==Short||mode==Both)require(shorts>1&&writes>2,"short writes completed");
 if(mode==PartialEio)require(shorts==1&&writes==2,"partial content preceded EIO");
 if(expected){require(!exists(destination),"failure published no destination");require(!exists(staged),"staging path removed after failure");require(dir.entries().empty(),"no orphan temporary after failure");}
 else{
  struct stat st;require(::stat(destination.c_str(),&st)==0,"success output exists");require((st.st_mode&0777)==0600,"success mode0600");
  std::ifstream in(destination,std::ios::binary);std::vector<uint8_t> actual((std::istreambuf_iterator<char>(in)),std::istreambuf_iterator<char>());require(actual==data,"success exact content");
  require(!exists(staged),"temporary name removed after retain");require(dir.entries().size()==1,"only retained output remains");
 }
 require(polls>0,"observer callback retained");std::cout<<"PASS scenario="<<name(mode)<<" writes="<<writes<<" closes="<<closes<<" polls="<<polls<<'\n';
}
}
int main(int argc,char** argv){
 try{
  if(argc==2&&std::string(argv[1])=="--allocation-only")run(test::Alloc);
  else for(test::Mode m:{test::Alloc,test::Fchmod,test::WriteEio,test::WriteZero,test::Fsync,test::CloseError,test::Normal,test::Eintr,test::Short,test::Both,test::PartialEio})run(m);
  std::cout<<"RESULT checks="<<test::checks<<" scenarios="<<test::scenarios<<" real_filesystem=true injected_syscall_failures=true\n";return 0;
 }catch(const std::exception& e){test::active=false;test::fail_new=false;std::cerr<<"FAIL scenario="<<test::scenarios<<" checks="<<test::checks<<" reason="<<e.what()<<'\n';return 1;}
}
