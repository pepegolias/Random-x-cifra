// CPU admission helpers; no global host settings are changed here.
#ifndef RX_KDF_CPU_POLICY_HPP
#define RX_KDF_CPU_POLICY_HPP
#include <algorithm>
#include <cstdint>
#include <set>
#include <stdexcept>
#include <string>
#include <sys/prctl.h>

namespace rxargon { namespace cpupolicy {
inline std::set<unsigned> cpu_list(const std::string& text) {
    std::set<unsigned> result;
    size_t at=0;
    auto number=[&](){
        if(at==text.size()||text[at]<'0'||text[at]>'9')
            throw std::runtime_error("Lista de CPUs invalida");
        unsigned n=0;
        do {
            n=n*10+unsigned(text[at++]-'0');
            if(n>999999)throw std::runtime_error("ID de CPU fora do limite");
        }while(at<text.size()&&text[at]>='0'&&text[at]<='9');
        return n;
    };
    for(;;){
        const auto first=number();
        const auto last=at<text.size()&&text[at]=='-'?(++at,number()):first;
        if(last<first||last-first>=65536)
            throw std::runtime_error("Intervalo de CPU invalido");
        for(unsigned i=first;i<=last;++i) {
            if(!result.insert(i).second||result.size()>65536)
                throw std::runtime_error("Lista de CPUs inconsistente");
        }
        if(at==text.size()||(at==text.size()-1&&text[at]=='\n'))return result;
        if(text[at++]!=',')throw std::runtime_error("Separador de CPU invalido");
    }
}
inline bool isolated(unsigned cpu,const std::set<unsigned>& online,const std::set<unsigned>& siblings) {
    if(!online.count(cpu)||!siblings.count(cpu))throw std::runtime_error("Topologia de CPU inconsistente");
    for(auto sibling:siblings)if(sibling!=cpu&&online.count(sibling))return false;
    return true;
}
inline bool branch_history_protected(const std::string& line) {
    if(line=="Not affected")return true;
    if(line.compare(0,12,"Mitigation: ")!=0)return false;
    const auto start=line.find("; BHI: ");
    if(start==std::string::npos)return false;
    const auto begin=start+7, end=line.find(';',begin);
    const auto entry=line.substr(begin,end==std::string::npos?end:end-begin);
    return entry=="Not affected"||entry=="BHI_DIS_S"||entry=="SW loop"||
           entry=="SW loop, KVM SW loop"||entry=="SW loop, KVM: SW loop";
}
inline bool branch_disabled(long state) {
    return state==PR_SPEC_NOT_AFFECTED||
           (state>0&&!(state&PR_SPEC_ENABLE)&&(state&(PR_SPEC_DISABLE|PR_SPEC_FORCE_DISABLE)));
}
template<class Read,class Set>
bool enforce_branch(Read read,Set set) {
    const long state=read();
    if(branch_disabled(state))return true;
    return state>0&&(state&PR_SPEC_PRCTL)&&set()==0&&branch_disabled(read());
}
}}
#endif
