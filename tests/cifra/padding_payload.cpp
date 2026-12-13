#include "padding_payload.hpp"
#include <array>
#include <iostream>
#include <vector>
namespace p=cifra::padding;
int main(){
    constexpr size_t limit=64*1024*1024;
    std::array<uint8_t,p::block_size> random;
    for(size_t i=0;i<random.size();++i)random[i]=uint8_t(i*37+11);
    unsigned cases=0;
    for(size_t n:{0u,1u,32u,1015u,1016u,1017u,1024u,65535u,67108864u}){
        std::vector<uint8_t> bytes(n,0x5a);
        const size_t expected=p::size_for(n,limit);
        p::append(bytes,random.data(),random.size(),limit);
        auto extra=expected-n-p::trailer_size;
        if(bytes.size()!=expected||extra==0||extra>random.size()||
           p::original_size(bytes.data(),bytes.size(),limit)!=n||
           !std::all_of(bytes.begin(),bytes.begin()+n,[](uint8_t b){return b==0x5a;})||
           !std::equal(bytes.begin()+n,bytes.begin()+n+extra,random.begin()))return 1;
        ++cases;
    }
    try {p::size_for(limit+1,limit);return 1;}catch(const std::invalid_argument&){++cases;}
    const std::vector<uint8_t> too_small(16);
    try {p::original_size(too_small.data(),too_small.size(),limit);return 1;}catch(const std::invalid_argument&){++cases;}
    std::cout<<"PASS "<<cases<<" checks de padding (sem rede)\n";
}
