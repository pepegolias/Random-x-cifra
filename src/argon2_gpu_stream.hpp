// RandomX-Cifra #29 candidate. SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>

namespace rxargon { namespace gpu_stream {
constexpr uint64_t flag = uint64_t{1} << 62;
constexpr uint32_t rounds = 16384;
constexpr size_t block_bytes = 1024;
constexpr size_t state_bytes = 64;

inline void le32(uint8_t* p, uint32_t value) {
    for (unsigned i=0;i<4;++i) p[i]=uint8_t(value>>(8*i));
}
inline void le64(uint8_t* p, uint64_t value) {
    for (unsigned i=0;i<8;++i) p[i]=uint8_t(value>>(8*i));
}
inline uint64_t from_le64(const uint8_t* p) {
    uint64_t value=0;
    for (unsigned i=0;i<8;++i) value|=uint64_t(p[i])<<(8*i);
    return value;
}

struct Workspace {
    std::array<uint8_t,64> state{};
    // Fixed domain field (zero padded), two LE32 values, prior state and a block.
    std::array<uint8_t,16+8+state_bytes+block_bytes> input{};
};

// The caller owns and must wipe ws; block_at serializes exactly one 1 KiB block.
// Hash512(out,bytes,n) must use BLAKE2b-512 and must write all 64 bytes or throw.
template<class BlockAt, class Hash512, class Check>
void walk(const uint8_t* tail, uint32_t blocks, uint32_t lanes,
          Workspace& ws, BlockAt block_at, Hash512 hash512, Check check) {
    if(!tail||!blocks||!lanes||lanes>64||lanes>blocks||blocks%lanes)
        throw std::invalid_argument("Geometria #29 invalida");
    constexpr uint8_t seed_domain[16]={'R','X','C','/','S','2','9','/','S','E','E','D'};
    constexpr uint8_t step_domain[16]={'R','X','C','/','S','2','9','/','S','T','E','P'};
    auto* in=ws.input.data();
    check();
    std::copy_n(seed_domain,sizeof(seed_domain),in);
    le32(in+16,blocks);le32(in+20,lanes);
    std::copy_n(tail,block_bytes,in+24);
    hash512(ws.state.data(),in,24+block_bytes);
    std::copy_n(step_domain,sizeof(step_domain),in);
    for(uint32_t i=0;i<rounds;++i) {
        if((i&255u)==0)check();
        const uint32_t j=uint32_t(from_le64(ws.state.data())%blocks);
        le32(in+16,i);le32(in+20,j);
        std::copy(ws.state.begin(),ws.state.end(),in+24);
        block_at(j,in+24+state_bytes);
        hash512(ws.state.data(),in,ws.input.size());
    }
    check();
}
}
}
