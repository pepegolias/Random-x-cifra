#ifndef RX_ARGON2_PAGE_LAYOUT_H
#define RX_ARGON2_PAGE_LAYOUT_H
#include <stdint.h>
/* Map 4 logical 1 KiB blocks per 4 KiB page, staying inside the pinned
 * reservation. Apply a permutation, not mremap, to disperse matrix indices. */
static inline uint32_t rx_layout_block(uint32_t index,uint32_t pages,uint32_t stride,uint32_t shift){
    if(!stride)return index;
    return (uint32_t)(((uint64_t)(index/4)*stride+shift)%pages)*4+(index&3u);
}
static inline uint32_t rx_page_gcd(uint32_t a,uint32_t b){
    while(b){const uint32_t r=a%b;a=b;b=r;}
    return a;
}
#endif
