// BSD-3-Clause. Shamir key custody, not threshold execution of the cipher.
#pragma once
#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace cifra { namespace shares {
constexpr size_t key_size=1280, meta_size=28, wire_size=meta_size+key_size;
constexpr unsigned max_shares=32;
// Multiplication in GF(2^8) modulo x^8+x^4+x^3+x+1. Fixed loop and
// arithmetic selectors, with no secret-indexed lookup tables.
inline uint8_t multiply(uint8_t a,uint8_t b) noexcept {
    uint8_t r=0;
    for(unsigned i=0;i<8;++i){
        r ^= uint8_t(a & (0u-unsigned(b&1u)));
        a=uint8_t((unsigned(a)<<1)^(0x1bu&(0u-unsigned(a>>7))));
        b=uint8_t(b>>1);
    }
    return r;
}
inline uint8_t inverse(uint8_t a) noexcept {
    uint8_t p=1;
    for(unsigned i=0;i<8;++i){if((254u>>i)&1u)p=multiply(p,a);a=multiply(a,a);}
    return p;
}
// coeff consists of k-1 arrays of key_size bytes, lowest degree first.
inline uint8_t eval(uint8_t original,const uint8_t* coeff,unsigned k,size_t offset,uint8_t x) noexcept {
    uint8_t value=0;
    for(unsigned i=k-1;i>0;--i)value=multiply(value,x)^coeff[(i-1)*key_size+offset];
    return multiply(value,x)^original;
}
// Input indices are validated, distinct and nonzero before this call.
inline uint8_t weight(const uint8_t* indices,size_t n,size_t i) noexcept {
    uint8_t factor=1;
    for(size_t j=0;j<n;++j)if(j!=i)
        factor=multiply(factor,multiply(indices[j],inverse(indices[j]^indices[i])));
    return factor;
}
struct Cohort {
    unsigned threshold=0, total=0;
    size_t count=0;
    std::array<uint8_t,max_shares> indices{};
    std::array<uint8_t,16> batch{};
    void accept(const uint8_t* part,size_t length){
        if(!part||length!=wire_size||std::memcmp(part,"RXSHARE1",8)||part[11]!=0||
           part[8]<2||part[8]>part[9]||part[9]>max_shares||part[10]<1||part[10]>part[9])
            throw std::invalid_argument("Cota de chave invalida");
        if(!count){
            threshold=part[8];total=part[9];std::copy_n(part+12,batch.size(),batch.begin());
        }else if(part[8]!=threshold||part[9]!=total||
                 !std::equal(batch.begin(),batch.end(),part+12))
            throw std::invalid_argument("As cotas nao pertencem a mesma divisao");
        if(count>=threshold)throw std::invalid_argument("Informe exatamente o limiar de cotas");
        if(std::find(indices.begin(),indices.begin()+count,part[10])!=indices.begin()+count)
            throw std::invalid_argument("Cota de chave repetida");
        indices[count++]=part[10];
    }
    bool complete() const noexcept { return threshold>=2&&count==threshold; }
};
}}
