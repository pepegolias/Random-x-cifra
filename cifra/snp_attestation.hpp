#pragma once
#include "cifra.hpp"
#include <ctime>
namespace cifra { namespace snp {
constexpr size_t PolicyBytes=208, ReportBytes=1184;
using Digest=rxsecure::Array<uint8_t,32>;
using Challenge=rxsecure::Array<uint8_t,64>;
bool verify(const Bytes& policy,const Bytes& authority,const Bytes& vcek,
            const Bytes& report,const Digest& binary,const Challenge& challenge,std::time_t now);
void require_guest();
void require_debug_clear();
}}
