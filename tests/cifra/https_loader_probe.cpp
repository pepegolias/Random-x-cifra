// Non-secret loader-order probe, not a cipher or memory-protection bypass.
#include "curl_api.hpp"
#include <openssl/crypto.h>
#include <cstdio>
#include <cstring>
int main(){
    CRYPTO_malloc_fn m;CRYPTO_realloc_fn r;CRYPTO_free_fn f;
    CRYPTO_get_mem_functions(&m,&r,&f);
    if(CRYPTO_set_mem_functions(m,r,f)!=1)return 1;
    cifra::remote::CurlApi api;
    const auto* v=api.version_info(CURLVERSION_NOW);
    if(!v||!v->ssl_version||std::strncmp(v->ssl_version,"OpenSSL/",8))return 2;
    std::puts("PASS: allocator registration precedes real libcurl/OpenSSL dependency loading");return 0;
}
