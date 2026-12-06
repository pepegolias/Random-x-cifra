#include "curl_api.hpp"
#include <dlfcn.h>
#include <stdexcept>
namespace cifra { namespace remote {
CurlApi::CurlApi() {
    library=dlopen("libcurl.so.4",RTLD_NOW|RTLD_LOCAL);
    if(!library)throw std::runtime_error("Nao foi possivel carregar libcurl.so.4; verifique dependencias e MEMLOCK");
    try {
#define RXC_BIND(name) name=reinterpret_cast<decltype(name)>(dlsym(library,"curl_" #name)); \
    if(!name)throw std::runtime_error("libcurl sem as funcoes HTTPS obrigatorias")
        RXC_BIND(global_init_mem);RXC_BIND(global_cleanup);RXC_BIND(version_info);
        RXC_BIND(easy_init);RXC_BIND(easy_cleanup);RXC_BIND(easy_setopt);
        RXC_BIND(easy_getinfo);RXC_BIND(easy_perform);
#undef RXC_BIND
    } catch(...) {dlclose(library);library=nullptr;throw;}
}
CurlApi::~CurlApi(){if(library)dlclose(library);}
} }
