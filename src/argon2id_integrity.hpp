// Local integrity checks for Argon2id outputs; no on-disk format changes.
#ifndef RX_ARGON2ID_INTEGRITY_HPP
#define RX_ARGON2ID_INTEGRITY_HPP
#include <stddef.h>
#include "blake2/blake2.h"
#include "secure_memory.hpp"
#include <algorithm>
#include <cstdint>
#include <stdexcept>

namespace rxargon { namespace integrity {
[[noreturn]] inline void fail() {
    throw std::runtime_error("Verificacao de integridade Argon2id falhou");
}

// Volatile writes keep the redundant state observable in optimized builds.
// A single software invariant cannot exclude correlated hardware faults.
class Progress {
    const uint32_t total_;
    volatile uint32_t up_=0, down_;
    volatile uint64_t slices_=0;
public:
    explicit Progress(uint32_t total):total_(total),down_(total){}
    void check() const {
        if(uint64_t(up_)+down_!=total_)fail();
    }
    bool more() const {
        check();
        return up_<total_ && down_>0;
    }
    uint32_t pass() const {check();return up_;}
    void before_slice(uint32_t pass,uint8_t slice) const {
        check();
        if(pass!=up_||slice>=4||slices_!=uint64_t(pass)*4+slice)fail();
    }
    void after_slice(uint32_t pass,uint8_t slice) {
        before_slice(pass,slice);
        ++slices_;
    }
    void after_pass() {
        check();
        if(down_==0||slices_!=(uint64_t(up_)+1)*4)fail();
        ++up_;--down_;check();
    }
    void finish() const {
        if(up_!=total_||down_!=0||slices_!=uint64_t(total_)*4)fail();
    }
};

inline void public_work() {
    uint8_t randomness=0;
    rx_secure_random(&randomness,sizeof(randomness));
    volatile uint32_t scratch=0xa5a55a5au;
    // No key, IV, matrix address, sleep, or signal handling depends on this.
    for(unsigned i=0;i<(randomness&31u);++i)
        scratch=(scratch<<5)^(scratch>>2)^0x9e3779b9u;
}

template<class Check>
void matrix_digest(const uint8_t* matrix,size_t size,uint8_t* out,Check check) {
    blake2b_state s{};
    rxsecure::Guard wipe(&s,sizeof(s));
    const char domain[]="RXC/ARGON2ID/MATRIX-CHECK/v1";
    if(blake2b_init(&s,16)||blake2b_update(&s,domain,sizeof(domain)-1))fail();
    for(size_t offset=0;offset<size;) {
        check();
        const size_t n=std::min<size_t>(1024*1024,size-offset);
        if(blake2b_update(&s,matrix+offset,n))fail();
        offset+=n;
    }
    if(blake2b_final(&s,out,16))fail();
    check();
}

template<class Check,class Derive>
void verify(uint8_t* matrix,size_t size,uint8_t* out,size_t out_size,
            Check check,Derive derive_once,bool restricted=false) {
    try {
        rxsecure::Bytes a(out_size), b(out_size);
        rxsecure::Array<uint8_t,16> d1,d2;
        check();
        derive_once(a.data());
        matrix_digest(matrix,size,d1.data(),check);
        rx_secure_wipe(matrix,size);
        check();
        derive_once(b.data());
        matrix_digest(matrix,size,d2.data(),check);
        volatile uint8_t diff=0;
        for(size_t i=0;i<d1.size();++i)diff|=d1[i]^d2[i];
        for(size_t i=0;i<out_size;++i)diff|=a[i]^b[i];
        if(diff)fail();
        if(restricted){
            rx_secure_wipe(matrix,size);
            check();
            derive_once(b.data());
            matrix_digest(matrix,size,d2.data(),check);
            for(size_t i=0;i<d1.size();++i)diff|=d1[i]^d2[i];
            for(size_t i=0;i<out_size;++i)diff|=a[i]^b[i];
            if(diff)fail();
        }
        check();
        std::copy(a.begin(),a.end(),out);
        check();
    } catch(...) {
        rx_secure_wipe(out,out_size);
        rx_secure_wipe(matrix,size);
        throw;
    }
}
}}
#endif
