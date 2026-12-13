// BSD-3-Clause. Authenticated RXCIFR15 padding extension.
#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
namespace cifra { namespace padding {
constexpr size_t block_size=1024, trailer_size=8;
constexpr uint64_t flag=uint64_t{1}<<63;
inline size_t size_for(size_t original,size_t limit){
    if(original>limit||limit>SIZE_MAX-block_size-trailer_size)
        throw std::invalid_argument("Tamanho invalido para padding");
    return ((original+trailer_size)/block_size+1)*block_size;
}
inline size_t original_size(const uint8_t* plain,size_t length,size_t limit){
    if(!plain||length<block_size||length%block_size||length>size_for(limit,limit))
        throw std::invalid_argument("Padding invalido");
    uint64_t original=0;
    for(unsigned i=0;i<trailer_size;++i)
        original|=uint64_t(plain[length-trailer_size+i])<<(8*i);
    if(original>limit||size_for(static_cast<size_t>(original),limit)!=length)
        throw std::invalid_argument("Padding invalido");
    return static_cast<size_t>(original);
}
template<class Buffer>
void append(Buffer& plain,const uint8_t* random,size_t random_size,size_t limit){
    const auto original=plain.size();
    const auto length=size_for(original,limit);
    const auto extra=length-original-trailer_size;
    if(!random||random_size<extra)throw std::invalid_argument("Padding aleatorio incompleto");
    plain.resize(length);
    std::copy_n(random,extra,plain.data()+original);
    for(unsigned i=0;i<trailer_size;++i)
        plain[length-trailer_size+i]=static_cast<uint8_t>(uint64_t(original)>>(8*i));
}
}}
