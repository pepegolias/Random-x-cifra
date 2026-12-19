#include "crypto_runtime.hpp"
#include "secure_memory.hpp"
#include <openssl/crypto.h>
#include <algorithm>
#include <cstring>
#include <limits>
#include <stdexcept>
namespace cifra { namespace crypto {
struct alignas(std::max_align_t) Allocation { size_t size; };
void* allocate(size_t n) noexcept {
    if(n>std::numeric_limits<size_t>::max()-sizeof(Allocation))return nullptr;
    auto* h=static_cast<Allocation*>(rx_secure_alloc(sizeof(Allocation)+n));
    if(!h)return nullptr;h->size=n;return h+1;
}
void release(void* p) noexcept {if(p)rx_secure_free(static_cast<Allocation*>(p)-1);}
void* resize(void* p,size_t n) noexcept {
    if(!p)return allocate(n);if(!n){release(p);return nullptr;}
    void* result=allocate(n);if(!result)return nullptr;
    std::memcpy(result,p,std::min(n,(static_cast<Allocation*>(p)-1)->size));release(p);return result;
}
void* zero_allocate(size_t n,size_t size) noexcept {
    if(size&&n>std::numeric_limits<size_t>::max()/size)return nullptr;
    void* p=allocate(n*size);if(p)std::memset(p,0,n*size);return p;
}
char* duplicate(const char* s) noexcept {
    size_t n=std::strlen(s)+1;auto* p=static_cast<char*>(allocate(n));if(p)std::memcpy(p,s,n);return p;
}
namespace {
void* malloc_ssl(size_t n,const char*,int){return allocate(n);}
void* realloc_ssl(void* p,size_t n,const char*,int){return resize(p,n);}
void free_ssl(void* p,const char*,int){release(p);}
struct Runtime {
    Runtime(){
        rxsecure::require();
        if(CRYPTO_set_mem_functions(malloc_ssl,realloc_ssl,free_ssl)!=1)
            throw std::runtime_error("OpenSSL foi inicializado sem alocador protegido; recusado");
        if(OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG,nullptr)!=1)
            throw std::runtime_error("Falha ao inicializar OpenSSL sem configuracao externa");
    }
    ~Runtime(){OPENSSL_cleanup();}
};
}
void require(){static Runtime runtime;}
} }
