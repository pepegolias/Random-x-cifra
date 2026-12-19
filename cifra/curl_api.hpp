#pragma once
#include <curl/curl.h>

namespace cifra { namespace remote {
// Load curl only AFTER installing OpenSSL's protected allocator. Some distro
// curl dependencies initialize OpenSSL in ELF constructors, before main.
struct CurlApi {
    void* library=nullptr;
    decltype(&::curl_global_init_mem) global_init_mem=nullptr;
    decltype(&::curl_global_cleanup) global_cleanup=nullptr;
    decltype(&::curl_version_info) version_info=nullptr;
    decltype(&::curl_easy_init) easy_init=nullptr;
    decltype(&::curl_easy_cleanup) easy_cleanup=nullptr;
    decltype(&::curl_easy_setopt) easy_setopt=nullptr;
    decltype(&::curl_easy_getinfo) easy_getinfo=nullptr;
    decltype(&::curl_easy_perform) easy_perform=nullptr;
    CurlApi();
    ~CurlApi();
    CurlApi(const CurlApi&)=delete;CurlApi& operator=(const CurlApi&)=delete;
};
} }
