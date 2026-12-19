// Actual CLI dispatch/filesystem fixture. All inputs are synthetic test data.
// DMA, page locking, remote entropy, heavy IV KDF, TPM salt and kernel mutation
// are test doubles; production binaries never link this file.
#define main rxc_cli_entry_for_test
#include "../../cifra/main.cpp"
#undef main
#include <filesystem>
#include <sstream>
#include <fstream>
#include <vector>
#include <functional>
namespace fixture {
unsigned checks=0,scenarios=0,polls=0,fail_poll=0,created=0,destroyed=0,provider_calls=0,commits=0;
bool active=false,setup_failure=false,provider_unobserved=false,read_tracking=false,read_eintr=false,poll_tracking=false,poll_eintr=false;
size_t read_max=0;unsigned read_calls=0,poll_calls=0,read_checks=0;int timeout_max=0;
std::string last_error;
void demand(bool value,const char* what){++checks;if(!value)throw std::runtime_error(what);}
struct Temp {
 std::string path;
 Temp(){char b[]="/tmp/rx-cli-guards-XXXXXX";auto p=mkdtemp(b);if(!p)throw std::runtime_error("mkdtemp");path=p;}
 ~Temp(){std::error_code ec;std::filesystem::remove_all(path,ec);}
 std::string file(const char* n)const{return path+"/"+n;}
 size_t count()const{return std::distance(std::filesystem::directory_iterator(path),std::filesystem::directory_iterator());}
};
struct Pipe {int r,w;Pipe(){int f[2];if(::pipe(f))throw std::runtime_error("pipe");r=f[0];w=f[1];}~Pipe(){if(r>=0)::close(r);if(w>=0)::close(w);}void close_write(){::close(w);w=-1;}};
void write(const std::string& path,const uint8_t* data,size_t size){std::ofstream f(path,std::ios::binary);f.write(reinterpret_cast<const char*>(data),size);if(!f)throw std::runtime_error("fixture file write");}
void reset(unsigned failure=0,bool setup=false){polls=created=destroyed=provider_calls=commits=0;fail_poll=failure;setup_failure=setup;active=false;provider_unobserved=false;stopped=0;}
void provider(){++provider_calls;if(!active||polls==0)provider_unobserved=true;}
int command(std::vector<std::string> words){std::vector<char*> argv;for(auto& w:words)argv.push_back(&w[0]);std::ostringstream out,err;auto* o=std::cout.rdbuf(out.rdbuf());auto* e=std::cerr.rdbuf(err.rdbuf());int r=run_main(int(argv.size()),argv.data());std::cout.rdbuf(o);std::cerr.rdbuf(e);last_error=err.str();return r;}
void lifecycle(){demand(!active,"watch destroyed on return");demand(created==1&&destroyed==1,"single watch lifetime");demand(!provider_unobserved,"provider observed before and throughout call");}
void mode(const std::string& path){struct stat st{};demand(::stat(path.c_str(),&st)==0,"output exists");demand((st.st_mode&0777)==0600,"output mode 0600");}
const char* names[]={"keygen","ivgen","saltgen","iv-derive","security-init","policy-advance"};
std::vector<std::string> words(unsigned which,const Temp& input,const Temp& output,int pepper){
 switch(which){
 case 0:return {"cifra",names[which],"--in",input.file("chosen"),"--out",output.file("result")};
 case 1:case 2:return {"cifra",names[which],"--out",output.file("result")};
 case 3:return {"cifra",names[which],"--central-iv",input.file("root"),"--day","2026-11-17","--group","4","--user","9","--out",output.file("result")};
 case 4:return {"cifra",names[which],"--authority-public",input.file("public"),"--policy",input.file("policy"),"--pepper-fd",std::to_string(pepper)};
 default:return {"cifra",names[which],"--policy",input.file("policy")};
 }
}
void payload(Pipe& p){uint8_t bytes[32];for(unsigned i=0;i<32;++i)bytes[i]=uint8_t(i+11);if(::write(p.w,bytes,32)!=32)throw std::runtime_error("fixture pipe write");p.close_write();}
}
namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){++fixture::created;if(fixture::setup_failure)throw std::runtime_error("fixture DMA setup failure");fixture::active=true;}
DmaWatch::~DmaWatch()noexcept{fixture::active=false;++fixture::destroyed;}
void DmaWatch::check(){if(!fixture::active)throw std::runtime_error("observer not alive");++fixture::polls;if(fixture::polls==fixture::fail_poll)throw std::runtime_error("fixture DMA poll failure");}
}
namespace cifra {namespace remote {
void fill(uint8_t* out,size_t count,const volatile std::sig_atomic_t*){fixture::provider();for(size_t i=0;i<count;++i)out[i]=uint8_t(0xa0+(i%31));}
void fill(uint8_t* out,size_t count,const volatile std::sig_atomic_t* stopped,const std::function<void()>& check){if(check)check();fill(out,count,stopped);if(check)check();}
}}
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
extern "C" cifra::Salt __wrap__ZN5cifra11hybrid_saltERKN8rxsecure5ArrayIhLm1280ELb1EEEjjjjb(const cifra::Salt& input,uint32_t,uint32_t,uint32_t,uint32_t,bool){fixture::provider();cifra::Salt result;for(size_t i=0;i<result.size();++i)result[i]=input[i]^0x5a;return result;}
extern "C" cifra::IvAssignment __wrap__ZN5cifra14derive_user_ivERKN8rxsecure5ArrayIhLm1024ELb0EEEjjj(const cifra::IV& root,uint32_t day,uint32_t group,uint32_t user){fixture::provider();cifra::IvAssignment a;a.day=day;a.group=group;a.user=user;for(size_t i=0;i<a.base.size();++i)a.base[i]=root[i]^0x5a;return a;}
extern "C" void __wrap__ZN5cifra9provisionERKN8rxsecure5ArrayIhLm32ELb0EEERKNS_6PolicyES4_(const rxsecure::Array<uint8_t,32>& pub,const cifra::Policy& policy,const rxsecure::Array<uint8_t,32>& pepper){fixture::provider();fixture::demand(policy.epoch==93&&policy.lanes==1,"provision parsed policy preserved");for(size_t i=0;i<32;++i){fixture::demand(pub[i]==uint8_t(i+1),"provision public input preserved");fixture::demand(pepper[i]==uint8_t(i+11),"provision pepper input preserved");}++fixture::commits;}
extern "C" void __wrap__ZN5cifra14advance_policyERKNS_6PolicyE(const cifra::Policy& policy){fixture::provider();fixture::demand(policy.epoch==93&&policy.lanes==1,"advance parsed policy preserved");++fixture::commits;}
extern "C" ssize_t __real_read(int,void*,size_t);
extern "C" ssize_t __wrap_read(int fd,void* data,size_t n){if(fixture::read_tracking){++fixture::read_calls;fixture::read_max=std::max(fixture::read_max,n);if(fixture::read_eintr){fixture::read_eintr=false;errno=EINTR;return -1;}}return __real_read(fd,data,n);}
extern "C" int __real_poll(pollfd*,nfds_t,int);
extern "C" int __wrap_poll(pollfd* fds,nfds_t n,int timeout){if(fixture::poll_tracking){++fixture::poll_calls;fixture::timeout_max=std::max(fixture::timeout_max,timeout);if(fixture::poll_eintr){fixture::poll_eintr=false;errno=EINTR;return -1;}}return __real_poll(fds,n,timeout);}
int main(){using namespace fixture;try{
 Temp inputs;std::vector<uint8_t> chosen={1,3,0,7,9,11,13};write(inputs.file("chosen"),chosen.data(),chosen.size());
 uint8_t root[1024];for(size_t i=0;i<sizeof(root);++i)root[i]=uint8_t(i%251);write(inputs.file("root"),root,sizeof(root));
 uint8_t pub[32];for(unsigned i=0;i<32;++i)pub[i]=uint8_t(i+1);write(inputs.file("public"),pub,sizeof(pub));
 cifra::Policy policy;policy.epoch=93;policy.lanes=policy.cache_lanes=1;auto policy_bytes=policy.serialize();write(inputs.file("policy"),policy_bytes.data(),policy_bytes.size());
 unsigned command_polls[6]{};
 for(unsigned which=0;which<6;++which){
  {++scenarios;Temp output;Pipe p;payload(p);reset();demand(command(words(which,inputs,output,p.r))==0,"CLI command success");command_polls[which]=polls;lifecycle();demand(provider_calls>0,"selected synthetic provider executed");
   if(which<4){demand(commits==0,"file commands do not mutate keyring");mode(output.file("result"));demand(output.count()==1,"no staging orphan on success");auto bytes=read_file(output.file("result"),1280);
    if(which==0){demand(bytes.size()==1280,"key exact length");demand(std::equal(chosen.begin(),chosen.end(),bytes.begin()),"chosen key bytes preserved including NUL");for(size_t i=chosen.size();i<bytes.size();++i)demand(bytes[i]==uint8_t(0xa0+((i-chosen.size())%31)),"key entropy suffix exact");}
    if(which==1||which==2){demand(bytes.size()==(which==1?1024:1280),"IV/salt exact size");for(size_t i=0;i<bytes.size();++i)demand(bytes[i]==uint8_t(uint8_t(0xa0+(i%31))^(which==2?0x5a:0)),"IV/salt serialization preserves provider bytes");}
    if(which==3){auto a=cifra::IvAssignment::parse(bytes);demand(a.day==20261117&&a.group==4&&a.user==9,"derived assignment metadata preserved");for(size_t i=0;i<a.base.size();++i)demand(a.base[i]==uint8_t(root[i]^0x5a),"derived IV serialization exact");}
   }else{demand(commits==1,"exactly one irreversible provider invocation");demand(output.count()==0,"kernel commands create no output files");}
  }
  for(unsigned failure=1;failure<=command_polls[which];++failure){++scenarios;Temp output;Pipe p;payload(p);reset(failure);demand(command(words(which,inputs,output,p.r))==1,"injected command fault refused");demand(polls==failure,"requested fault poll reached");lifecycle();demand(output.count()==0,"fault leaves no output or staging file");demand(commits==0,"fault before commit invokes no kernel mutation");}
  {++scenarios;Temp output,missing;Pipe p;payload(p);reset(0,true);demand(command(words(which,missing,output,p.r))==1,"watch setup failure rejected");demand(last_error.find("fixture DMA setup failure")!=std::string::npos,"watch construction precedes inputs/providers");demand(provider_calls==0&&commits==0&&polls==0&&!active&&created==1&&destroyed==0,"failed setup performs no work");demand(output.count()==0,"failed setup leaves no files");}
 }
 // Actual regular file reads, >2 chunks and interrupted first read. The callback
 // must be checked again before retry and before every subsequent read attempt.
 for(bool interrupted:{false,true}){++scenarios;Temp input;std::vector<uint8_t> bytes(2*65536+17,0x6d);write(input.file("large"),bytes.data(),bytes.size());read_tracking=true;read_eintr=interrupted;read_max=read_calls=read_checks=0;auto actual=read_file(input.file("large"),bytes.size(),[]{++read_checks;});read_tracking=false;demand(actual.size()==bytes.size()&&std::equal(bytes.begin(),bytes.end(),actual.begin()),"chunked read exact bytes");demand(read_max<=65536,"regular reads bounded to 64 KiB");demand(read_calls>=4+unsigned(interrupted),"all chunks EOF and retry read");demand(read_checks>=read_calls,"observer is checked at least for each read attempt");}
 {++scenarios;Temp input;std::vector<uint8_t> bytes(131073,0x6d);write(input.file("large"),bytes.data(),bytes.size());unsigned checks_before_failure=0;bool failed=false;try{(void)read_file(input.file("large"),bytes.size(),[&](){if(++checks_before_failure==4)throw std::runtime_error("fixture input cancellation");});}catch(const std::runtime_error&){failed=true;}demand(failed&&checks_before_failure==4,"input read cancellation propagates");}
 // Empty writer remains open: neither EOF nor payload can satisfy the wait.
 // An injected cancellation must terminate within one bounded poll, not 30 sec.
 for(bool interrupted:{false,true}){++scenarios;Pipe p;poll_tracking=true;poll_eintr=interrupted;poll_calls=0;timeout_max=0;unsigned callback_checks=0;bool failed=false;auto start=std::chrono::steady_clock::now();try{(void)read_pepper_pipe(std::to_string(p.r),[&](){if(++callback_checks==5)throw std::runtime_error("fixture pipe cancellation");});}catch(const std::runtime_error& e){failed=std::string(e.what())=="fixture pipe cancellation";}poll_tracking=false;auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count();demand(failed,"idle pipe watchdog cancellation propagated");demand(poll_calls>0&&timeout_max<=100,"pepper poll uses bounded 100 ms waits");demand(elapsed<1500,"idle pipe promptly cancels before fixed 30 s deadline");demand(!poll_eintr,"injected poll interruption consumed");}
 // Observer syscalls may replace errno; EINTR must survive that observation.
 for(bool inject_read:{false,true}){++scenarios;Pipe p;payload(p);poll_tracking=true;poll_eintr=!inject_read;read_tracking=inject_read;read_eintr=inject_read;poll_calls=0;read_calls=0;auto pepper=read_pepper_pipe(std::to_string(p.r),[]{errno=EAGAIN;});poll_tracking=false;read_tracking=false;demand(!poll_eintr&&!read_eintr,"pepper EINTR retried despite observer errno clobber");for(unsigned i=0;i<32;++i)demand(pepper[i]==uint8_t(i+11),"pepper exact bytes after interrupted input");}
 std::cout<<"PASS checks="<<checks<<" scenarios="<<scenarios;for(unsigned i=0;i<6;++i)std::cout<<" "<<names[i]<<"_polls="<<command_polls[i];std::cout<<"\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL checks="<<checks<<" scenarios="<<scenarios<<" error="<<e.what()<<"\n";return 1;}}
