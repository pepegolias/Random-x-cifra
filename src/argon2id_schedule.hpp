// Secret-independent launch order. Never reorder blocks within a lane.
#ifndef RX_ARGON2ID_SCHEDULE_HPP
#define RX_ARGON2ID_SCHEDULE_HPP
#include <array>
#include <cstdint>
#include <stdexcept>
#include <utility>

namespace rxargon { namespace schedule {
template<class Word> uint32_t below(uint32_t cap,Word word) {
    if(cap==0)throw std::invalid_argument("Limite invalido de ordem Argon2id");
    const uint64_t span=uint64_t(1)<<32;
    const uint64_t bound=span-(span%cap);
    for(unsigned tries=0;tries<32;++tries) {
        const uint32_t value=word();
        if(value<bound)return value%cap;
    }
    throw std::runtime_error("Amostragem da ordem Argon2id falhou");
}

template<class Word>
std::array<uint32_t,64> lane_order(uint32_t lanes,Word word) {
    if(lanes==0||lanes>64)throw std::invalid_argument("Numero de faixas invalido");
    std::array<uint32_t,64> order{};
    for(uint32_t i=0;i<lanes;++i)order[i]=i;
    for(uint32_t i=lanes;i>1;--i)
        std::swap(order[i-1],order[below(i,word)]);
    return order;
}
}}
#endif
