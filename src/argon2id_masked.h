// Experimental three-share implementation of the BlaMka permutation.
// Correctness does not imply physical leakage resistance. BSD-3-Clause.
#ifndef RX_ARGON2ID_MASKED_H
#define RX_ARGON2ID_MASKED_H
#include <stdint.h>
#include <stddef.h>
#include "secure_memory.h"

#define RX_MASK_WORDS 512u
typedef struct rx_mask_rng {
    uint64_t bank[RX_MASK_WORDS];
    unsigned next;
} rx_mask_rng;

typedef struct { uint64_t s[3]; } rx_mask_word;

static inline uint64_t rx_mask_word_random(rx_mask_rng* r) {
    if(r->next==RX_MASK_WORDS){
        rx_secure_random(r->bank,sizeof(r->bank));
        r->next=0;
    }
    const unsigned i=r->next++;
    const uint64_t v=r->bank[i];
    r->bank[i]=0;
    return v;
}
static inline rx_mask_word rx_mask_split(uint64_t x,rx_mask_rng* r) {
    const uint64_t a=rx_mask_word_random(r);
    const uint64_t b=rx_mask_word_random(r);
    const rx_mask_word z={{a,b,x^a^b}};return z;
}
static inline uint64_t rx_mask_join(rx_mask_word x) {
    return x.s[0]^x.s[1]^x.s[2];
}
static inline rx_mask_word rx_mask_xor(rx_mask_word a,rx_mask_word b) {
    for(unsigned i=0;i<3;++i)a.s[i]^=b.s[i];
    return a;
}
static inline rx_mask_word rx_mask_shl(rx_mask_word a,unsigned n) {
    for(unsigned i=0;i<3;++i)a.s[i]<<=n;
    return a;
}
static inline rx_mask_word rx_mask_ror(rx_mask_word a,unsigned n) {
    for(unsigned i=0;i<3;++i)a.s[i]=(a.s[i]>>n)|(a.s[i]<<(64-n));
    return a;
}
static inline rx_mask_word rx_mask_and(rx_mask_word a,rx_mask_word b,rx_mask_rng* r) {
    rx_mask_word z;
    for(unsigned i=0;i<3;++i)z.s[i]=a.s[i]&b.s[i];
    for(unsigned i=0;i<3;++i)for(unsigned j=i+1;j<3;++j) {
        const uint64_t fresh=rx_mask_word_random(r);
        z.s[i]^=fresh;
        z.s[j]^=fresh^(a.s[i]&b.s[j])^(a.s[j]&b.s[i]);
    }
    return z;
}
static inline rx_mask_word rx_mask_add(rx_mask_word a,rx_mask_word b,rx_mask_rng* r) {
    const rx_mask_word initial=rx_mask_xor(a,b);
    rx_mask_word p=initial,g=rx_mask_and(a,b,r);
    for(unsigned n=1;n<=32;n<<=1){
        g=rx_mask_xor(g,rx_mask_and(p,rx_mask_shl(g,n),r));
        if(n<32)p=rx_mask_and(p,rx_mask_shl(p,n),r);
    }
    return rx_mask_xor(initial,rx_mask_shl(g,1));
}
static inline rx_mask_word rx_mask_mul_low(rx_mask_word a,rx_mask_word b,rx_mask_rng* r) {
    rx_mask_word partials[32];
    for(unsigned i=0;i<3;++i)a.s[i]&=UINT64_C(0xffffffff);
    for(unsigned bit=0;bit<32;++bit){
        rx_mask_word select;
        for(unsigned i=0;i<3;++i)select.s[i]=0-((b.s[i]>>bit)&UINT64_C(1));
        partials[bit]=rx_mask_shl(rx_mask_and(a,select,r),bit);
    }
    // Carry-save reduction, with a single carry-propagating addition at the end.
    unsigned count=32;
    while(count>2){
        const rx_mask_word x=partials[--count],y=partials[--count],z=partials[--count];
        const rx_mask_word xy=rx_mask_xor(x,y);
        const rx_mask_word c0=rx_mask_and(x,y,r);
        const rx_mask_word c1=rx_mask_and(xy,z,r);
        const rx_mask_word carry=rx_mask_xor(c0,c1);
        partials[count++]=rx_mask_xor(xy,z);
        partials[count++]=rx_mask_shl(carry,1);
    }
    const rx_mask_word result=rx_mask_add(partials[0],partials[1],r);
    rx_secure_wipe(partials,sizeof(partials));
    return result;
}
static inline rx_mask_word rx_mask_blamka(rx_mask_word a,rx_mask_word b,rx_mask_rng* r) {
    const rx_mask_word prod=rx_mask_mul_low(a,b,r);
    return rx_mask_add(rx_mask_add(a,b,r),rx_mask_shl(prod,1),r);
}
static inline void rx_mask_g(rx_mask_word* a,rx_mask_word* b,rx_mask_word* c,rx_mask_word* d,rx_mask_rng* r) {
    *a=rx_mask_blamka(*a,*b,r);*d=rx_mask_ror(rx_mask_xor(*d,*a),32);
    *c=rx_mask_blamka(*c,*d,r);*b=rx_mask_ror(rx_mask_xor(*b,*c),24);
    *a=rx_mask_blamka(*a,*b,r);*d=rx_mask_ror(rx_mask_xor(*d,*a),16);
    *c=rx_mask_blamka(*c,*d,r);*b=rx_mask_ror(rx_mask_xor(*b,*c),63);
}
static inline void rx_mask_round(rx_mask_word* block,const unsigned k[16],rx_mask_rng* r) {
    for(unsigned i=0;i<4;++i)
        rx_mask_g(&block[k[i]],&block[k[4+i]],&block[k[8+i]],&block[k[12+i]],r);
    for(unsigned i=0;i<4;++i)
        rx_mask_g(&block[k[i]],&block[k[4+((i+1)&3)]],
                  &block[k[8+((i+2)&3)]],&block[k[12+((i+3)&3)]],r);
}
#endif
