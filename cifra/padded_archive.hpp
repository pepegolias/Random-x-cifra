#pragma once
#include "cifra.hpp"
namespace cifra { namespace padding {
constexpr size_t Bucket=1024*1024, Header=40, Tag=32, MaxWire=MAX_PLAIN+Header+Tag;
Bytes pack(const Bytes& archive,const Bytes& secret,size_t bucket_mib=0);
bool unpack(const Bytes& packed,const Bytes& secret,Bytes& archive);
}}
