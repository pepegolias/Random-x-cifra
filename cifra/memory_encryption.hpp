#pragma once
#include <cstdint>
#include <string>
namespace cifra { namespace memenc {
inline bool intel_tme_active(uint64_t activate,uint64_t exclude){
    return (activate&3)==3 && !(activate&(uint64_t(1)<<31)) && !(exclude&(uint64_t(1)<<11));
}
bool amd_kernel_flags(const std::string&);
bool match_intel_record(const std::string&,const std::string& boot,const std::string& cpus);
void require_active();
}}
