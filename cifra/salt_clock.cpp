#include "salt_clock.hpp"
#include "direct_syscalls.h"
#include <ctime>
#include <limits>
#include <stdexcept>
namespace cifra { namespace detail {
SaltClockSample sample_salt_clocks() {
    // The supported Linux ABI uses signed time_t of at most 64 bits. Keep the
    // seconds and nanoseconds separate: no duration subtraction or multiply.
    static_assert(std::numeric_limits<time_t>::is_signed &&
                  std::numeric_limits<time_t>::digits <= 63,
                  "Salt clock encoding requires signed time_t at most 64 bits");
    SaltClockSample sample{};
    const clockid_t clocks[]={CLOCK_REALTIME_COARSE,CLOCK_MONOTONIC_RAW};
    for(unsigned i=0;i<2;++i) {
        struct timespec now{};
        if(rx_direct_clock_gettime(clocks[i],&now)!=0)
            throw std::runtime_error("Salt: amostragem suplementar de clock falhou");
        if(now.tv_nsec<0 || now.tv_nsec>=1000000000L ||
           (i==1 && now.tv_sec<0))
            throw std::runtime_error("Salt: amostra de clock fora da faixa");
        // Conversion to uint64_t is defined modulo 2^64, including negative
        // civil timestamps; backwards wall-clock movement is not an error.
        const uint64_t seconds=static_cast<uint64_t>(now.tv_sec);
        const uint32_t nanos=static_cast<uint32_t>(now.tv_nsec);
        for(unsigned j=0;j<8;++j)sample[12*i+j]=uint8_t(seconds>>(8*j));
        for(unsigned j=0;j<4;++j)sample[12*i+8+j]=uint8_t(nanos>>(8*j));
    }
    return sample;
}
}}
