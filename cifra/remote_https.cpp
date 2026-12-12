#include "remote_random.hpp"
#include "curl_api.hpp"
#include "crypto_runtime.hpp"
#include "roughtime.hpp"
#include <curl/curl.h>
#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>
#include <ctime>
#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <limits>
#include <stdexcept>
#include <string>

namespace cifra { namespace remote {
namespace {
struct OpenSslMemory {OpenSslMemory(){crypto::require();}};
class Runtime {
    OpenSslMemory ssl_memory_; // must precede the dlopen of curl/dependencies
public:
    CurlApi api;
    Runtime() {
        if(api.global_init_mem(CURL_GLOBAL_DEFAULT,crypto::allocate,crypto::release,crypto::resize,crypto::duplicate,crypto::zero_allocate)!=CURLE_OK)
            throw std::runtime_error("Nao foi possivel inicializar HTTPS protegido");
        const auto* version=api.version_info(CURLVERSION_NOW);
        if(!version||!version->ssl_version||std::strncmp(version->ssl_version,"OpenSSL/",8)!=0) {
            api.global_cleanup();
            throw std::runtime_error("Esta compilacao requer libcurl com OpenSSL para proteger a memoria TLS");
        }
    }
    ~Runtime(){api.global_cleanup();}
};
struct Handle {
    CurlApi& api;
    CURL* value;
    explicit Handle(CurlApi& functions):api(functions),value(api.easy_init()){
        if(!value)throw std::runtime_error("Nao foi possivel criar conexao HTTPS protegida");
    }
    ~Handle(){api.easy_cleanup(value);}
    template<class T> void set(CURLoption option,T value_to_set) {
        if(api.easy_setopt(value,option,value_to_set)!=CURLE_OK)throw std::runtime_error("Configuracao HTTPS obrigatoria indisponivel");
    }
};
struct Response {
    rxsecure::Bytes body;
    const volatile std::sig_atomic_t* stopped;
    const std::function<void()>& observer;
    std::exception_ptr error;
    bool rejected=false;
    Response(const volatile std::sig_atomic_t* flag,const std::function<void()>& check)
        :stopped(flag),observer(check){body.reserve(MAX_RESPONSE);}
    bool poll() noexcept {
        if(rejected)return false;
        try {
            if(stopped&&*stopped)throw std::runtime_error("Geracao interrompida");
            if(observer)observer();
            return true;
        } catch(...) {error=std::current_exception();rejected=true;return false;}
    }
};
size_t receive(char* bytes,size_t size,size_t count,void* user) noexcept {
    auto& response=*static_cast<Response*>(user);
    if(!response.poll())return 0;
    if(size&&count>MAX_RESPONSE/size) {response.rejected=true;return 0;}
    size_t n=size*count;
    if(n>MAX_RESPONSE-response.body.size()){response.rejected=true;return 0;}
    try {
        response.body.insert(response.body.end(),bytes,bytes+n);
        return response.poll()?n:0;
    } catch(...){response.error=std::current_exception();response.rejected=true;return 0;}
}
// OpenSSL still performs the normal chain and hostname verification. Only
// its reference time is replaced, and every cert must cover the whole interval.
int cert_time(X509_STORE_CTX* verify,void* data) noexcept {
    try {
        const auto& sample=*static_cast<const roughtime::Sample*>(data);
        const auto now=roughtime::advance(sample,roughtime::raw_tick());
        if(now.upper>uint64_t(std::numeric_limits<time_t>::max()))
            throw std::runtime_error("Tempo assinado fora da faixa");
        time_t lo=static_cast<time_t>(now.lower),hi=static_cast<time_t>(now.upper);
        auto* param=X509_STORE_CTX_get0_param(verify);
        if(!param)throw std::runtime_error("Parametros X.509 indisponiveis");
        X509_VERIFY_PARAM_set_time(param,lo);
        const int result=X509_verify_cert(verify);
        if(result!=1)return result;
        auto* chain=X509_STORE_CTX_get0_chain(verify);
        if(!chain||sk_X509_num(chain)<=0)throw std::runtime_error("Cadeia TLS indisponivel");
        for(int i=0;i<sk_X509_num(chain);++i){
            auto* cert=sk_X509_value(chain,i);
            if(X509_cmp_time(X509_get0_notBefore(cert),&lo)!=-1||
               X509_cmp_time(X509_get0_notAfter(cert),&hi)!=1)
                throw std::runtime_error("Certificado fora do intervalo de tempo assinado");
        }
        return 1;
    }catch(...){
        X509_STORE_CTX_set_error(verify,X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
}
CURLcode set_time_verification(CURL*,void* ctx,void* data) noexcept {
    if(!ctx||!data)return CURLE_SSL_CERTPROBLEM;
    SSL_CTX_set_cert_verify_callback(static_cast<SSL_CTX*>(ctx),cert_time,data);
    return CURLE_OK;
}
int progress(void* user,curl_off_t,curl_off_t,curl_off_t,curl_off_t) noexcept {
    auto& response=*static_cast<Response*>(user);
    return response.poll()?0:1;
}
}
rxsecure::Bytes request(size_t count,const volatile std::sig_atomic_t* stopped) {
    return request(count,stopped,std::function<void()>{});
}
rxsecure::Bytes request(size_t count,const volatile std::sig_atomic_t* stopped,const std::function<void()>& check) {
    if(count<1||count>MAX_BYTES)throw std::invalid_argument("Pedido csprng.xyz fora do limite");
    if(stopped&&*stopped)throw std::runtime_error("Geracao interrompida");
    if(check)check();
    // libcurl can write TLS session secrets when this variable is set.
    // Refuse even an empty setting, before loading libcurl or opening a socket.
    if(std::getenv("SSLKEYLOGFILE")!=nullptr)
        throw std::runtime_error("HTTPS recusado: remova SSLKEYLOGFILE do ambiente");
    Runtime runtime;Response response(stopped,check);
    auto trusted=roughtime::fetch([&]{
        if(!response.poll()){
            if(response.error)std::rethrow_exception(response.error);
            throw std::runtime_error("HTTPS interrompido");
        }
    });
    {
    // Response must outlive easy_cleanup: libcurl may call transfer callbacks
    // while shutting down a handle. Capture and rethrow those failures too.
    Handle handle(runtime.api);
    const std::string url="https://csprng.xyz/v1/api?length="+std::to_string(count)+"&format=base64";
    handle.set(CURLOPT_URL,url.c_str());
    handle.set(CURLOPT_PROTOCOLS_STR,"https");handle.set(CURLOPT_REDIR_PROTOCOLS_STR,"https");
    handle.set(CURLOPT_FOLLOWLOCATION,0L);handle.set(CURLOPT_MAXREDIRS,0L);
    handle.set(CURLOPT_SSL_VERIFYPEER,1L);handle.set(CURLOPT_SSL_VERIFYHOST,2L);
    // Proxies would introduce a separate TLS verification context.
    handle.set(CURLOPT_PROXY,"");
    handle.set(CURLOPT_SSL_SESSIONID_CACHE,0L);
    handle.set(CURLOPT_SSL_CTX_FUNCTION,set_time_verification);
    handle.set(CURLOPT_SSL_CTX_DATA,&trusted);
    handle.set(CURLOPT_SSLVERSION,long(CURL_SSLVERSION_TLSv1_2));
    handle.set(CURLOPT_HTTP_VERSION,long(CURL_HTTP_VERSION_1_1));
    handle.set(CURLOPT_VERBOSE,0L);
    handle.set(CURLOPT_HTTPGET,1L);handle.set(CURLOPT_NETRC,long(CURL_NETRC_IGNORED));
    handle.set(CURLOPT_CONNECTTIMEOUT,10L);handle.set(CURLOPT_TIMEOUT,30L);handle.set(CURLOPT_NOSIGNAL,1L);
    handle.set(CURLOPT_FAILONERROR,1L);handle.set(CURLOPT_MAXFILESIZE_LARGE,curl_off_t(MAX_RESPONSE));
    handle.set(CURLOPT_WRITEFUNCTION,receive);handle.set(CURLOPT_WRITEDATA,&response);
    handle.set(CURLOPT_NOPROGRESS,0L);handle.set(CURLOPT_XFERINFOFUNCTION,progress);
    handle.set(CURLOPT_XFERINFODATA,&response);
    handle.set(CURLOPT_USERAGENT,"RandomX-Cifra/10.1.0");
    if(check)check();
    CURLcode result=runtime.api.easy_perform(handle.value);
    if(response.error)std::rethrow_exception(response.error);
    if(check)check();
    if(stopped&&*stopped)throw std::runtime_error("Geracao interrompida; nenhuma saida criada");
    if(result!=CURLE_OK||response.rejected)
        throw std::runtime_error("Falha HTTPS ao obter bytes de csprng.xyz (codigo "+std::to_string(int(result))+"); verifique rede, certificados e MEMLOCK. Sem fallback local");
    long status=0;
    if(runtime.api.easy_getinfo(handle.value,CURLINFO_RESPONSE_CODE,&status)!=CURLE_OK||status!=200)
        throw std::runtime_error("csprng.xyz retornou HTTP diferente de 200; nenhuma saida criada");
    }
    if(response.error)std::rethrow_exception(response.error);
    if(check)check();
    return std::move(response.body);
}
} }
