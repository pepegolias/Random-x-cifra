#pragma once
#include "cifra.hpp"
#include "roughtime.hpp"
namespace cifra { namespace snp {
constexpr size_t PolicyBytes=208, ReportBytes=1184;
using Digest=rxsecure::Array<uint8_t,32>;
using Challenge=rxsecure::Array<uint8_t,64>;
bool verify(const Bytes& policy,const Bytes& authority,const Bytes& vcek,
            const Bytes& report,const Digest& binary,const Challenge& challenge,const roughtime::Interval& now);
// Transport proof only; seal/unlock still require the normal SNP authority receipt.
Bytes channel_report(const Challenge& challenge);
bool verify_channel_report(const Bytes& report,const Digest& binary,const Challenge& challenge);
bool guest_policy_installed();
void require_guest();
void serve_remote_verifier();
std::array<uint8_t,64> authorize_remote_request(const Bytes&,const Bytes&,const Bytes&,
    const Bytes&,const Bytes&,const std::array<uint8_t,32>&,const roughtime::Interval&);
void require_debug_clear();
}}
