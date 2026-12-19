#include "kdf_cpu_policy.hpp"
#include <cstdio>
using namespace rxargon::cpupolicy;
namespace {
unsigned n=0;
void check(bool v,const char* why){++n;if(!v)throw std::runtime_error(why);}
template<class F> void reject(F f,const char* why){
    bool bad=false;
    try{f();}catch(const std::runtime_error&){bad=true;}
    check(bad,why);
}
}
int main(){try{
    check(cpu_list("0-3,6,1024\n")==std::set<unsigned>({0,1,2,3,6,1024}),"CPU lists parse with off-mask values");
    check(isolated(0,cpu_list("0,6"),cpu_list("0,4")),"offline sibling admissible");
    check(!isolated(0,cpu_list("0,1024"),cpu_list("0,1024")),"online sibling outside process affinity still rejected");
    check(isolated(6,cpu_list("0,6"),cpu_list("6")),"non-SMT core admissible");
    reject([](){isolated(0,cpu_list("0"),cpu_list("1"));},"missing own sibling ID");
    reject([](){isolated(0,cpu_list("1"),cpu_list("0"));},"offline own CPU");
    for(const auto* v:{"","0,","1-0","1,1","0-1000000","1, 2","0-65536"})
        reject([&](){cpu_list(v);},"bad sysfs value accepted");
    check(branch_history_protected("Not affected"),"kernel not affected");
    check(branch_history_protected("Mitigation: Enhanced IBRS; IBPB: conditional; BHI: BHI_DIS_S"),"BHI hardware accepted");
    check(branch_history_protected("Mitigation: Retpolines; BHI: SW loop, KVM SW loop"),"BHI software accepted");
    check(!branch_history_protected("Mitigation: Enhanced IBRS; BHI: Vulnerable"),"eIBRS does not imply BHI mitigation");
    check(!branch_history_protected("Mitigation: Retpolines"),"missing BHI status rejected");
    check(!branch_history_protected("Vulnerable; BHI: BHI_DIS_S"),"vulnerable baseline rejected");
    unsigned writes=0;
    auto set=[&](){++writes;return 0L;};
    check(enforce_branch([](){return long(PR_SPEC_NOT_AFFECTED);},set)&&!writes,"not affected needs no change");
    check(enforce_branch([](){return long(PR_SPEC_DISABLE);},set)&&!writes,"always mitigated accepted");
    check(!enforce_branch([](){return long(PR_SPEC_ENABLE);},set)&&!writes,"unconfigurable and enabled refused");
    check(!enforce_branch([](){return -1L;},set)&&!writes,"unavailable query refused");
    check(enforce_branch([&](){return writes?long(PR_SPEC_FORCE_DISABLE):long(PR_SPEC_PRCTL|PR_SPEC_ENABLE);},set)&&writes==1,"policy set and readback confirmed");
    check(!enforce_branch([](){return long(PR_SPEC_PRCTL|PR_SPEC_ENABLE);},set),"ignored change refused");
    std::printf("PASS %u topology and speculation-policy checks\n",n);
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL: %s\n",e.what());return 1;}}
