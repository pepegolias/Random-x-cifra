#include "argon2_dram.hpp"
#include <cerrno>
#include <cctype>
#include <dirent.h>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

namespace rxargon { namespace dram {
void seed_guard(void* page,uint64_t word){
    auto p=static_cast<volatile uint64_t*>(page);
    for(size_t i=0;i<GuardBytes/8;++i)p[i]=word;
}
bool guard_intact(const void* page,uint64_t word){
    const auto p=static_cast<const volatile uint64_t*>(page);
    uint64_t diff=0;
    for(size_t i=0;i<GuardBytes/8;++i)diff|=p[i]^word;
    return diff==0;
}
namespace {
bool listed(const std::string& root,const std::string& prefix,std::vector<std::string>& out){
    std::unique_ptr<DIR,int(*)(DIR*)> dir(::opendir(root.c_str()),::closedir);
    if(!dir)return false;
    for(;;){
        errno=0;auto* entry=readdir(dir.get());
        if(!entry)return errno==0;
        const std::string name=entry->d_name;
        if(name.compare(0,prefix.size(),prefix)!=0||name.size()==prefix.size())continue;
        bool numeric=true;
        for(size_t i=prefix.size();i<name.size();++i)
            numeric&=std::isdigit(static_cast<unsigned char>(name[i]))!=0;
        if(numeric)out.push_back(root+"/"+name);
    }
}
}
bool ecc_reported_active(){
    // Conservative software evidence, not an attestation of DRAM hardware.
    std::vector<std::string> controllers;
    if(!listed("/sys/devices/system/edac/mc","mc",controllers)||controllers.empty())return false;
    for(const auto& mc:controllers){
        std::vector<std::string> dimms;
        if(!listed(mc,"dimm",dimms)||dimms.empty())return false;
        for(const auto& dimm:dimms){
            std::ifstream in(dimm+"/dimm_edac_mode");
            std::string mode,extra;
            if(!(in>>mode)||in>>extra)return false;
            if(mode!="SECDED"&&mode!="S4ECD4ED"&&mode!="S8ECD8ED"&&mode!="S16ECD16ED")
                return false;
        }
    }
    return true;
}
}}
