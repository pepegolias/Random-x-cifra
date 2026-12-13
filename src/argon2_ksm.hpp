#pragma once
#include <cstdint>
namespace rxargon { namespace ksm {
inline bool suspect_cow(long minor0,long minor1,long major0,long major1,uint64_t cycles){
    return major1>major0||(minor1>minor0&&cycles>=50000);
}
void probe_public_page(volatile uint64_t*);
}}
