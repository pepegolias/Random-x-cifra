#include "key_shares.hpp"
#include <array>
#include <iostream>
#include <vector>
namespace s=cifra::shares;
int main(){
    if(s::multiply(0x57,0x13)!=0xfe)return 1;
    for(unsigned a=1;a<256;++a)if(s::multiply(uint8_t(a),s::inverse(uint8_t(a)))!=1)return 2;
    constexpr size_t n=5,k=3;
    std::array<uint8_t,s::key_size> original{};
    std::vector<uint8_t> coeff((k-1)*s::key_size);
    uint32_t state=0x4e86dc;
    auto byte=[&](){state=state*1664525u+1013904223u;return uint8_t(state>>24);};
    for(auto& v:original)v=byte();
    for(auto& v:coeff)v=byte();
    std::array<std::array<uint8_t,s::key_size>,n> parts{};
    for(size_t x=1;x<=n;++x)for(size_t j=0;j<original.size();++j)
        parts[x-1][j]=s::eval(original[j],coeff.data(),k,j,uint8_t(x));
    unsigned tested=0;
    for(uint8_t a=1;a<=n;++a)for(uint8_t b=a+1;b<=n;++b)for(uint8_t c=b+1;c<=n;++c){
        const uint8_t x[]={c,a,b};std::array<uint8_t,s::key_size> recovered{};
        for(size_t i=0;i<k;++i){
            const auto f=s::weight(x,k,i);
            for(size_t j=0;j<recovered.size();++j)recovered[j]^=s::multiply(parts[x[i]-1][j],f);
        }
        if(recovered!=original)return 3;
        ++tested;
    }
    auto share=[](uint8_t index,uint8_t group){
        std::array<uint8_t,s::wire_size> out{};
        std::copy_n(reinterpret_cast<const uint8_t*>("RXSHARE1"),8,out.begin());
        out[8]=3;out[9]=5;out[10]=index;out[12]=group;return out;
    };
    s::Cohort cohort;
    const auto a1=share(1,4),a2=share(2,4),a3=share(3,4),b2=share(2,8);
    cohort.accept(a1.data(),a1.size());
    if(cohort.complete())return 4;
    for(const auto& bad:{a1,b2}){
        try {cohort.accept(bad.data(),bad.size());return 5;}
        catch(const std::invalid_argument&){}
    }
    cohort.accept(a2.data(),a2.size());
    cohort.accept(a3.data(),a3.size());
    if(!cohort.complete())return 6;
    std::cout<<"PASS GF(256), 255 inverses, "<<tested<<" Shamir combinations 3-of-5\n";
}
