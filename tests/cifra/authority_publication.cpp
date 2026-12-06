// Command-level fixture: real Ed25519/filesystem, test-only DMA and page-lock stubs.
#define main rxc_cli_entry_for_test
#include "../../cifra/main.cpp"
#undef main
#include <filesystem>
#include <sstream>
#include <fstream>
#include <openssl/evp.h>
namespace fixture {
unsigned checks=0,scenarios=0,polls=0,fail_poll=0,created=0,destroyed=0,crypto_calls=0;
bool active=false,setup_failure=false,in_command=false,crypto_without_watch=false;
std::string last_error;
void demand(bool value,const char* what){++checks;if(!value)throw std::runtime_error(what);}
struct Temp {
 std::string path;
 Temp(){char b[]="/tmp/rx-authority-publication-XXXXXX";auto p=mkdtemp(b);if(!p)throw std::runtime_error("mkdtemp");path=p;}
 ~Temp(){std::error_code ec;std::filesystem::remove_all(path,ec);}
 std::string file(const char* n)const{return path+"/"+n;}
 size_t count()const{return std::distance(std::filesystem::directory_iterator(path),std::filesystem::directory_iterator());}
};
void reset(unsigned failure=0,bool setup=false){polls=created=destroyed=crypto_calls=0;fail_poll=failure;setup_failure=setup;active=false;crypto_without_watch=false;stopped=0;}
int command(std::vector<std::string> words){
 std::vector<char*> argv;for(auto& w:words)argv.push_back(&w[0]);
 std::ostringstream out,err;auto* o=std::cout.rdbuf(out.rdbuf());auto* e=std::cerr.rdbuf(err.rdbuf());in_command=true;
 int result=run_main(int(argv.size()),argv.data());in_command=false;std::cout.rdbuf(o);std::cerr.rdbuf(e);last_error=err.str();return result;
}
void lifecycle(){demand(!active,"watch destroyed on command return");demand(created==1&&destroyed==1,"exactly one watch lifetime");demand(!crypto_without_watch,"real crypto always observed");}
void mode(const std::string& p){struct stat st{};demand(stat(p.c_str(),&st)==0,"output exists");demand((st.st_mode&0777)==0600,"output mode 0600");}
std::vector<std::string> gen(const Temp& t){return {"cifra","authority-gen","--secret-out",t.file("secret"),"--public-out",t.file("public")};}
std::vector<std::string> sign(const Temp& t,const std::string& key){return {"cifra","policy-sign","--authority-key",key,"--epoch","91","--lanes","1","--out",t.file("policy")};}
}
namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){++fixture::created;if(fixture::setup_failure)throw std::runtime_error("fixture DMA setup failure");fixture::active=true;}
DmaWatch::~DmaWatch()noexcept{fixture::active=false;++fixture::destroyed;}
void DmaWatch::check(){if(!fixture::active)throw std::runtime_error("watch lifetime lost");++fixture::polls;if(fixture::polls==fixture::fail_poll)throw std::runtime_error("fixture DMA poll failure");}
}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
extern "C" EVP_PKEY* __real_EVP_PKEY_new_raw_private_key(int,ENGINE*,const unsigned char*,size_t);
extern "C" EVP_PKEY* __wrap_EVP_PKEY_new_raw_private_key(int t,ENGINE* e,const unsigned char* b,size_t n){
 if(fixture::in_command){++fixture::crypto_calls;if(!fixture::active||fixture::polls==0)fixture::crypto_without_watch=true;}
 return __real_EVP_PKEY_new_raw_private_key(t,e,b,n);
}
int main(){using namespace fixture;try{
 unsigned gen_polls=0,sign_polls=0;
 {
  ++scenarios;Temp t;reset();demand(command(gen(t))==0,"authority command success");gen_polls=polls;lifecycle();demand(crypto_calls>0,"real authority Ed25519 construction");mode(t.file("secret"));mode(t.file("public"));demand(t.count()==2,"authority pair has no orphan staging");
  auto seed=read_file(t.file("secret"),32),pub=read_file(t.file("public"),32);demand(seed.size()==32&&pub.size()==32,"authority exact lengths");
  EVP_PKEY* key=EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,seed.data(),seed.size());unsigned char derived[32];size_t size=32;demand(key&&EVP_PKEY_get_raw_public_key(key,derived,&size)==1&&size==32,"derive actual Ed25519 public key");EVP_PKEY_free(key);demand(cifra::equal(pub.data(),derived,32),"authority pair matches real Ed25519");
 }
 for(unsigned i=1;i<=gen_polls;++i){++scenarios;Temp t;reset(i);demand(command(gen(t))==1,"authority injected failure refused");demand(polls==i,"authority requested poll reached");lifecycle();demand(t.count()==0,"authority pair rolled back with no orphan");}
 Temp keys;{std::ofstream file(keys.file("seed"),std::ios::binary);for(unsigned i=0;i<32;++i)file.put(char(i+1));}
 {
  ++scenarios;Temp t;reset();demand(command(sign(t,keys.file("seed")))==0,"policy command success");sign_polls=polls;lifecycle();demand(crypto_calls>0,"real policy Ed25519 construction");mode(t.file("policy"));demand(t.count()==1,"policy no orphan staging");auto bytes=read_file(t.file("policy"),cifra::POLICY_SIZE);demand(bytes.size()==128,"policy exact serialized size");auto p=cifra::Policy::parse(bytes);demand(p.epoch==91&&p.lanes==1&&p.cache_lanes==1,"policy fields preserved");
  unsigned char seed[32],pub[32];for(unsigned i=0;i<32;++i)seed[i]=i+1;size_t n=32;EVP_PKEY* key=EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,seed,32);demand(key&&EVP_PKEY_get_raw_public_key(key,pub,&n)==1&&n==32,"derive synthetic signing public key");EVP_PKEY_free(key);demand(cifra::policy_signature(p,pub),"policy verifies real Ed25519");p.epoch++;demand(!cifra::policy_signature(p,pub),"tampered signed policy rejected");
 }
 for(unsigned i=1;i<=sign_polls;++i){++scenarios;Temp t;reset(i);demand(command(sign(t,keys.file("seed")))==1,"policy injected failure refused");demand(polls==i,"policy requested poll reached");lifecycle();demand(t.count()==0,"policy rolled back with no orphan");}
 for(bool policy:{false,true}){
  ++scenarios;Temp t;reset(0,true);demand(command(policy?sign(t,t.file("missing-key")):gen(t))==1,"setup failure refused");demand(last_error.find("fixture DMA setup failure")!=std::string::npos,"setup error precedes missing key or generation");demand(crypto_calls==0&&polls==0&&created==1&&destroyed==0&&!active,"no crypto or established lifetime after failed constructor");demand(t.count()==0,"setup failure leaves no files");
 }
 ++scenarios;{Temp t;reset(1);demand(command(sign(t,t.file("missing-key")))==1,"initial poll fails before secret read");demand(last_error.find("fixture DMA poll failure")!=std::string::npos,"initial poll precedes missing-key error");demand(crypto_calls==0&&t.count()==0,"initial poll prevents signing and staging");lifecycle();}
 std::cout<<"PASS checks="<<checks<<" scenarios="<<scenarios<<" authority_polls="<<gen_polls<<" policy_polls="<<sign_polls<<"\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL checks="<<checks<<" scenarios="<<scenarios<<" error="<<e.what()<<"\n";return 1;}}
