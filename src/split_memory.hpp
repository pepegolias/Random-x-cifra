// Local XOR shares. Reconstruction/consumption kernels: split_consume.S.
// This is not masking of all cryptographic intermediate states.
#pragma once
#include "secure_memory.hpp"
#include <cstring>

extern "C" uint64_t rx_split_add64(const uint8_t*,const uint8_t*,uint64_t);
extern "C" void rx_split_xor(uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*,size_t);
extern "C" uint32_t rx_split_schedule(const uint8_t*,const uint8_t*,const uint8_t*,uint32_t,uint32_t);

namespace rxsecure {
class Split : public Object {
    Bytes a_,b_;
    void range(size_t offset,size_t count) const {
        if(offset>size()||count>size()-offset)throw std::out_of_range("Fragmentos: intervalo invalido");
    }
public:
    explicit Split(size_t n) : a_(n),b_(n) {
        rx_secure_random(a_.data(),n);std::copy(a_.begin(),a_.end(),b_.begin());
    }
    Split(const Split&)=delete;
    Split& operator=(const Split&)=delete;
    Split(Split&& other) noexcept : a_(std::move(other.a_)),b_(std::move(other.b_)) {}
    Split& operator=(Split&& other) noexcept {
        if(this!=&other){clear();a_=std::move(other.a_);b_=std::move(other.b_);}return *this;
    }
    size_t size()const{return a_.size();}
    const uint8_t* share_a(size_t at=0)const{range(at,0);return a_.data()+at;}
    const uint8_t* share_b(size_t at=0)const{range(at,0);return b_.data()+at;}
    // Ingestion/output of a producer only. There is intentionally no reveal().
    void set(size_t at,const uint8_t* p,size_t n){
        range(at,n);if(!p&&n)throw std::invalid_argument("Fragmentos: entrada nula");
        for(size_t i=0;i<n;++i)b_[at+i]=a_[at+i]^p[i];
    }
    void capture(uint8_t* p,size_t n){
        if(n!=size())throw std::invalid_argument("Fragmentos: tamanho invalido");
        set(0,p,n);rx_secure_wipe(p,n);
    }
    void copy(size_t at,const Split& source,size_t from,size_t n){
        range(at,n);source.range(from,n);
        // Direct share-to-share copy: never create an unmasked temporary.
        std::copy_n(source.a_.data()+from,n,a_.data()+at);
        std::copy_n(source.b_.data()+from,n,b_.data()+at);
    }
    void xor_constant(uint8_t c){for(auto& b:b_)b^=c;}
    void zeros(size_t at,size_t n){range(at,n);std::copy_n(a_.data()+at,n,b_.data()+at);}
    void xor_into(uint8_t* out,const uint8_t* input,size_t at,size_t n)const{
        range(at,n);rx_split_xor(out,share_a(at),share_b(at),input,n);
    }
    // Destroy both complete allocations, not merely their logical length.
    void clear()noexcept{Bytes().swap(a_);Bytes().swap(b_);}
};
}
