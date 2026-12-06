// Real production transport/decoder with link-only curl and page-lock fixtures.
// No live network, credentials, production secrets or configurable production bypass.
#include "remote_random.hpp"
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#include <sys/mman.h>
#include <unistd.h>
namespace {
unsigned checks=0,scenarios=0,polls=0,erase_checks=0,erase_failures=0;
bool monitor_unmaps=false;
void demand(bool ok,const char* message){++checks;if(!ok)throw std::runtime_error(message);}
struct Marker : std::runtime_error {Marker():std::runtime_error("fixture observer failure") {}};
struct Temp {
 std::string path;
 Temp(){char p[]="/tmp/rx-https-dma-XXXXXX";auto* q=mkdtemp(p);if(!q)throw std::runtime_error("mkdtemp");path=q;}
 ~Temp(){unlink((path+"/response").c_str());unlink((path+"/log").c_str());rmdir(path.c_str());}
};
std::string b64(size_t n){const char* table="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";std::string s;
 for(size_t i=0;i<n;i+=3){unsigned a=i&255,b=(i+1)&255,c=(i+2)&255;s+=table[a>>2];s+=table[((a&3)<<4)|(i+1<n?b>>4:0)];s+=i+1<n?table[((b&15)<<2)|(i+2<n?c>>6:0)]:'=';s+=i+2<n?table[c&63]:'=';}return s;
}
std::string good(size_t n){return "{\"Status\":200,\"Data\":\""+b64(n)+"\",\"Time\":\"fixture\"}";}
void setup(const Temp& temp,size_t n,const std::string& payload){
 std::ofstream file(temp.path+"/response",std::ios::binary);file<<payload;file.close();
 setenv("RXC_TEST_RESPONSE",(temp.path+"/response").c_str(),1);setenv("RXC_TEST_LOG",(temp.path+"/log").c_str(),1);
 setenv("RXC_TEST_LENGTH",std::to_string(n).c_str(),1);setenv("RXC_TEST_HTTP","200",1);setenv("RXC_TEST_CURL","0",1);setenv("RXC_TEST_INTERRUPT","0",1);setenv("RXC_TEST_CLEANUP_PROGRESS","1",1);
 polls=0;
}
void unchanged(const std::array<uint8_t,1280>& output){for(auto x:output)demand(x==0xa5,"failed fill must leave caller bytes unchanged");}
}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
extern "C" int __real_rx_direct_munmap(void*,size_t);
extern "C" int __wrap_rx_direct_munmap(void* p,size_t n){
 if(monitor_unmaps){++erase_checks;const volatile uint8_t* b=static_cast<const volatile uint8_t*>(p);for(size_t i=0;i<n;++i)if(b[i]){++erase_failures;break;}}
 return __real_rx_direct_munmap(p,n);
}
int main(){try{
 Temp temp;volatile std::sig_atomic_t stopped=0;unsigned successful_polls=0;
 monitor_unmaps=true;
 for(size_t n:{size_t(1),size_t(2),size_t(3),size_t(1024),size_t(1280)}){
  ++scenarios;setup(temp,n,good(n));std::array<uint8_t,1280> output;output.fill(0xa5);
  cifra::remote::fill(output.data(),n,&stopped,[&](){++polls;});
  for(size_t i=0;i<n;++i)demand(output[i]==uint8_t(i),"valid decoded bytes preserved");
  for(size_t i=n;i<output.size();++i)demand(output[i]==0xa5,"untouched output tail");
  demand(polls>5,"entry, receive, progress, cleanup and completion observed");
  if(n==1280)successful_polls=polls;
 }
 // Every reachable success-path observer point, including curl cleanup, must
 // preserve the original exception and return without committing decoded bytes.
 for(unsigned at=1;at<=successful_polls;++at){
  ++scenarios;setup(temp,1280,good(1280));std::array<uint8_t,1280> output;output.fill(0xa5);bool marker=false;
  try{cifra::remote::fill(output.data(),output.size(),&stopped,[&](){if(++polls==at)throw Marker();});}catch(const Marker&){marker=true;}
  demand(marker,"original callback exception preserved");demand(polls>=at,"requested observer fault reached");unchanged(output);
 }
 std::vector<std::string> invalid={"{\"Status\":200,\"Data\":\"AA==\"}","{\"Status\":500,\"Data\":\"AAEC\"}",
  "{\"Status\":\"200\",\"Data\":\"AAEC\"}","{\"Data\":\"AAEC\"}","{\"Status\":200,\"Data\":\"!AEC\"}",
  "{\"Status\":200,\"Data\":\"AAEC\",\"Data\":\"AAEC\"}",good(3)+"{}",good(3).substr(0,good(3).size()-1),
  std::string(8193,' '),"<html>error</html>","{\"Status\":200,\"Data\":\"AAEC\",\"extra\":1}"};
 for(const auto& payload:invalid){++scenarios;setup(temp,3,payload);std::array<uint8_t,1280> output;output.fill(0xa5);bool failed=false;
  try{cifra::remote::fill(output.data(),3,&stopped,[&](){++polls;});}catch(const std::exception&){failed=true;}
  demand(failed,"invalid JSON/base64/body rejected");unchanged(output);
 }
 for(const char* code:{"60","28"}){++scenarios;setup(temp,3,good(3));setenv("RXC_TEST_CURL",code,1);std::array<uint8_t,1280> output;output.fill(0xa5);bool failed=false;
  try{cifra::remote::fill(output.data(),3,&stopped,[&](){++polls;});}catch(const std::exception&){failed=true;}
  demand(failed,"TLS/timeout error rejected without fallback");unchanged(output);
 }
 for(const char* status:{"302","500"}){++scenarios;setup(temp,3,good(3));setenv("RXC_TEST_HTTP",status,1);std::array<uint8_t,1280> output;output.fill(0xa5);bool failed=false;
  try{cifra::remote::fill(output.data(),3,&stopped,[&](){++polls;});}catch(const std::exception&){failed=true;}
  demand(failed,"non-200 HTTP rejected");unchanged(output);
 }
 ++scenarios;setup(temp,3,good(3));std::array<uint8_t,1280> output;output.fill(0xa5);bool failed=false;
 try{cifra::remote::fill(output.data(),3,&stopped,[&](){if(++polls==4)stopped=1;});}catch(const std::exception&){failed=true;}
 demand(failed,"signal flag seen during transfer");unchanged(output);stopped=0;
 ++scenarios;setup(temp,3,good(3));cifra::remote::fill(nullptr,0,&stopped,[&](){throw Marker();});demand(polls==0,"zero-count legacy no-op");
 ++scenarios;setup(temp,3,good(3));output.fill(0xa5);cifra::remote::fill(output.data(),3,&stopped);demand(output[0]==0&&output[1]==1&&output[2]==2,"legacy overload works");
 ++scenarios;setup(temp,1,"{\"Data\":\"AB==\",\"Status\":200}");failed=false;
 try{cifra::remote::fill(output.data(),1,&stopped);}catch(const std::exception&){failed=true;}
 demand(failed,"noncanonical base64 pad bits rejected");
 ++scenarios;setup(temp,1,"{\"Data\":\"AA\\u003d\\u003d\",\"Status\":200}");cifra::remote::fill(output.data(),1,&stopped);demand(output[0]==0,"JSON escapes/field order retained");
 demand(erase_checks>0&&erase_failures==0,"protected allocations zero before unmap");monitor_unmaps=false;
 std::cout<<"PASS checks="<<checks<<" scenarios="<<scenarios<<" success_polls="<<successful_polls<<" cleared_unmaps="<<erase_checks<<"\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL checks="<<checks<<" scenarios="<<scenarios<<" error="<<e.what()<<"\n";return 1;}}
