// Public, data-independent decoy addressing. Not an ORAM construction.
#ifndef RX_ARGON2_PUBLIC_TRAFFIC_H
#define RX_ARGON2_PUBLIC_TRAFFIC_H
#include <stdint.h>
static inline unsigned rx_traffic_offset(uint32_t ordinal,uint32_t phase){
    unsigned low=(ordinal+phase)&63u, reversed=0;
    for(unsigned i=0;i<6;++i){reversed=(reversed<<1)|(low&1u);low>>=1;}
    return reversed*8u; // 8 uint64_t per 64-byte cache line, within 4 KiB.
}
#endif
