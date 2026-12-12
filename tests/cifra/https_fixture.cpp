// Linked only into cifra-entropy-fixture, never the shipped CLI/library.
// The real transport code configures these stubs, which enforce its HTTPS
// policy and deliver controlled bodies in small fragments.
#include "remote_random.hpp"
#include "curl_api.hpp"
#include "hardware_counter.hpp"
#include <csignal>
#include <curl/curl.h>
#include <openssl/crypto.h>
#include <cstdarg>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <string>
#include <unistd.h>

namespace {
std::map<CURLoption,long> longs;
std::map<CURLoption,std::string> strings;
size_t (*writer)(char*,size_t,size_t,void*)=nullptr;
int (*progress_cb)(void*,curl_off_t,curl_off_t,curl_off_t,curl_off_t)=nullptr;
void* writer_data=nullptr;void* progress_data=nullptr;
curl_malloc_callback memory_alloc=nullptr;curl_free_callback memory_free=nullptr;
void fail(){_exit(97);}
int call_progress(){try{return progress_cb(progress_data,0,0,0,0);}catch(...){fail();}return 1;}
size_t call_writer(char* p,size_t n){try{return writer(p,1,n,writer_data);}catch(...){fail();}return 0;}
const char* setting(const char* name,const char* fallback=""){const char* value=std::getenv(name);return value?value:fallback;}
void policy() {
    for(const auto& pair:std::initializer_list<std::pair<CURLoption,long>>{
        {CURLOPT_SSL_VERIFYPEER,1},{CURLOPT_SSL_VERIFYHOST,2},{CURLOPT_FOLLOWLOCATION,0},
        {CURLOPT_MAXREDIRS,0},{CURLOPT_PROXY_SSL_VERIFYPEER,1},{CURLOPT_PROXY_SSL_VERIFYHOST,2},
        {CURLOPT_SSLVERSION,CURL_SSLVERSION_TLSv1_2},{CURLOPT_HTTP_VERSION,CURL_HTTP_VERSION_1_1},
        {CURLOPT_HTTPGET,1},{CURLOPT_NETRC,CURL_NETRC_IGNORED},{CURLOPT_CONNECTTIMEOUT,10},
        {CURLOPT_TIMEOUT,30},{CURLOPT_FAILONERROR,1},{CURLOPT_NOSIGNAL,1},{CURLOPT_NOPROGRESS,0}})
        if(!longs.count(pair.first)||longs[pair.first]!=pair.second)fail();
    if(strings[CURLOPT_PROTOCOLS_STR]!="https"||strings[CURLOPT_REDIR_PROTOCOLS_STR]!="https"||
       !writer||!writer_data||!progress_cb||!progress_data||longs[CURLOPT_MAXFILESIZE_LARGE]!=8192)fail();
    const std::string prefix="https://csprng.xyz/v1/api?length=";
    const std::string& url=strings[CURLOPT_URL];
    if(url.compare(0,prefix.size(),prefix)||url.substr(url.find('&'))!="&format=base64")fail();
    if(url!=prefix+setting("RXC_TEST_LENGTH")+"&format=base64")fail();
}
}
namespace cifra { namespace remote {
CurlApi::CurlApi(){
    global_init_mem=&::curl_global_init_mem;global_cleanup=&::curl_global_cleanup;
    version_info=&::curl_version_info;easy_init=&::curl_easy_init;easy_cleanup=&::curl_easy_cleanup;
    easy_setopt=&::curl_easy_setopt;easy_getinfo=&::curl_easy_getinfo;easy_perform=&::curl_easy_perform;
}
CurlApi::~CurlApi(){}
} }
extern "C" {
int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
int __wrap_rx_direct_mlockall(int){return 0;}
cifra::tpm::Counter __wrap__ZN5cifra3tpm21next_hardware_counterEv(){
    cifra::tpm::Counter c{};c.name.fill(0x55);c.name[0]=0;c.name[1]=0x0b;c.value=7;return c;
}
CURLcode curl_global_init_mem(long,curl_malloc_callback m,curl_free_callback f,curl_realloc_callback r,curl_strdup_callback s,curl_calloc_callback c) {
    memory_alloc=m;memory_free=f;void* p=c(4,4);if(!p)fail();
    for(int i=0;i<16;++i)if(static_cast<unsigned char*>(p)[i])fail();
    p=r(p,40);if(!p)fail();f(p);char* copy=s("test");if(!copy||std::strcmp(copy,"test"))fail();f(copy);return CURLE_OK;
}
void curl_global_cleanup(void){}
curl_version_info_data* curl_version_info(CURLversion) {static curl_version_info_data data{};data.ssl_version="OpenSSL/test";return &data;}
CURL* curl_easy_init(void){return static_cast<CURL*>(memory_alloc(1));}
void curl_easy_cleanup(CURL* p){if(std::strcmp(setting("RXC_TEST_CLEANUP_PROGRESS"),"1")==0&&progress_cb)call_progress();memory_free(p);}
CURLcode curl_easy_setopt(CURL*,CURLoption option,...) {
    va_list args;va_start(args,option);
    switch(option){
    case CURLOPT_URL:case CURLOPT_PROTOCOLS_STR:case CURLOPT_REDIR_PROTOCOLS_STR:case CURLOPT_USERAGENT:
        strings[option]=va_arg(args,const char*);break;
    case CURLOPT_WRITEFUNCTION:writer=va_arg(args,curl_write_callback);break;
    case CURLOPT_WRITEDATA:writer_data=va_arg(args,void*);break;
    case CURLOPT_XFERINFOFUNCTION:progress_cb=va_arg(args,curl_xferinfo_callback);break;
    case CURLOPT_XFERINFODATA:progress_data=va_arg(args,void*);break;
    case CURLOPT_MAXFILESIZE_LARGE:longs[option]=long(va_arg(args,curl_off_t));break;
    default:longs[option]=va_arg(args,long);break;
    }
    va_end(args);return CURLE_OK;
}
CURLcode curl_easy_getinfo(CURL*,CURLINFO info,...) {
    if(info!=CURLINFO_RESPONSE_CODE)fail();va_list args;va_start(args,info);
    *va_arg(args,long*)=std::strtol(setting("RXC_TEST_HTTP","200"),nullptr,10);va_end(args);return CURLE_OK;
}
CURLcode curl_easy_perform(CURL*) {
    policy();std::ofstream log(setting("RXC_TEST_LOG"));log<<strings[CURLOPT_URL]<<'\n';log.close();
    if(std::strcmp(setting("RXC_TEST_INTERRUPT"),"1")==0) {
        std::raise(SIGINT); // exercise the command signal handler; progress_data is opaque
        if(call_progress()!=1)fail();return CURLE_ABORTED_BY_CALLBACK;
    }
    if(call_progress())return CURLE_ABORTED_BY_CALLBACK;
    int code=std::atoi(setting("RXC_TEST_CURL","0"));if(code)return CURLcode(code);
    std::ifstream input(setting("RXC_TEST_RESPONSE"),std::ios::binary);if(!input)fail();
    rxsecure::Array<char,31> part;
    while(input) {input.read(part.data(),part.size());size_t n=size_t(input.gcount());
        if(call_progress())return CURLE_ABORTED_BY_CALLBACK;
        if(n&&call_writer(part.data(),n)!=n)return CURLE_WRITE_ERROR;
    }
    if(call_progress())return CURLE_ABORTED_BY_CALLBACK;
    return CURLE_OK;
}
}
