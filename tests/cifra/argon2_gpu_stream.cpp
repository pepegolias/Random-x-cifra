// RandomX-Cifra #29 candidate. SPDX-License-Identifier: BSD-3-Clause
#include "argon2_gpu_stream.hpp"
#include "blake2/blake2.h"
#include <array>
#include <iostream>

int main(){
    using namespace rxargon::gpu_stream;
    std::array<uint8_t,block_bytes> tail{};
    for(size_t i=0;i<tail.size();++i)tail[i]=uint8_t(7*i+13);
    Workspace w{};
    size_t visits=0,checks=0;
    const auto at=[&](uint32_t j,uint8_t* dst){
        if(j>=8)throw std::logic_error("bad index");
        ++visits;
        for(size_t i=0;i<block_bytes;++i)dst[i]=uint8_t(17*i+11*j+7);
    };
    const auto h=[](uint8_t* out,const uint8_t* bytes,size_t n){
        if(blake2b(out,state_bytes,bytes,n,nullptr,0))
            throw std::runtime_error("BLAKE2b");
    };
    walk(tail.data(),8,4,w,at,h,[&](){++checks;});
    constexpr const char* vector="ab2f2c32c9b5ff5f55f4fa522caa7ba45c14f40912ced5a2d31f58c7771bd2776ab2fc5ae2b5361ec1d2de12b1bbf5e09d71bdeeb53e5aa2d9b71d56b8086e2f"; // independent Python hashlib/struct reference
    constexpr char hex[]="0123456789abcdef";
    if(visits!=rounds||checks!=66)return 1;
    for(size_t i=0;i<w.state.size();++i)
        if(vector[i*2]!=hex[w.state[i]>>4]||vector[i*2+1]!=hex[w.state[i]&15])return 2;
    bool cancelled=false;
    try{
        visits=checks=0;
        walk(tail.data(),8,4,w,at,h,[&](){if(++checks==3)throw std::runtime_error("cancel");});
    }catch(const std::runtime_error&){cancelled=true;}
    if(!cancelled||visits!=256)return 3;
    try{
        walk(tail.data(),7,4,w,at,h,[](){});
        return 4;
    }catch(const std::invalid_argument&){}
    std::cout<<"#29: known-answer transcript, bounds and cancellation passed\n";
}
