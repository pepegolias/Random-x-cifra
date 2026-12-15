#include "curl_api.hpp"
namespace cifra { namespace remote {
CurlApi::CurlApi()
    :global_init_mem(::curl_global_init_mem),global_cleanup(::curl_global_cleanup),
     version_info(::curl_version_info),easy_init(::curl_easy_init),easy_cleanup(::curl_easy_cleanup),
     easy_setopt(::curl_easy_setopt),easy_getinfo(::curl_easy_getinfo),easy_perform(::curl_easy_perform){}
CurlApi::~CurlApi()=default;
}}
