// Four independent masked BlaMka G operations in AVX2.
// The masked circuit is unchanged; no claim of hardware leakage resistance.
#ifndef RX_ARGON2ID_MASKED_AVX2_H
#define RX_ARGON2ID_MASKED_AVX2_H
#include <immintrin.h>
#include "argon2id_masked.h"

typedef struct { __m256i s[3]; } rx_mask_vec;
static inline __m256i rx_vec_word(uint64_t a,uint64_t b,uint64_t c,uint64_t d){
    return _mm256_setr_epi64x((long long)a,(long long)b,(long long)c,(long long)d);
}
static inline __m256i rx_vec_random(rx_mask_rng* r){
    const uint64_t a=rx_mask_word_random(r),b=rx_mask_word_random(r);
    const uint64_t c=rx_mask_word_random(r),d=rx_mask_word_random(r);
    return rx_vec_word(a,b,c,d);
}
static inline rx_mask_vec rx_vec_xor(rx_mask_vec a,rx_mask_vec b){
    for(unsigned i=0;i<3;++i)a.s[i]=_mm256_xor_si256(a.s[i],b.s[i]);
    return a;
}
static inline rx_mask_vec rx_vec_and(rx_mask_vec a,rx_mask_vec b,rx_mask_rng* r){
    rx_mask_vec z;
    for(unsigned i=0;i<3;++i)z.s[i]=_mm256_and_si256(a.s[i],b.s[i]);
    for(unsigned i=0;i<3;++i)for(unsigned j=i+1;j<3;++j){
        const __m256i fresh=rx_vec_random(r);
        z.s[i]=_mm256_xor_si256(z.s[i],fresh);
        z.s[j]=_mm256_xor_si256(z.s[j],_mm256_xor_si256(fresh,
            _mm256_xor_si256(_mm256_and_si256(a.s[i],b.s[j]),_mm256_and_si256(a.s[j],b.s[i]))));
    }
    return z;
}
static inline rx_mask_vec rx_vec_left(rx_mask_vec a,unsigned n){
    const __m256i shift=_mm256_set1_epi64x(n);
    for(unsigned i=0;i<3;++i)a.s[i]=_mm256_sllv_epi64(a.s[i],shift);
    return a;
}
static inline rx_mask_vec rx_vec_ror(rx_mask_vec a,unsigned n){
    const __m256i lo=_mm256_set1_epi64x(n),hi=_mm256_set1_epi64x(64-n);
    for(unsigned i=0;i<3;++i)a.s[i]=_mm256_or_si256(
        _mm256_srlv_epi64(a.s[i],lo),_mm256_sllv_epi64(a.s[i],hi));
    return a;
}
static inline rx_mask_vec rx_vec_add(rx_mask_vec a,rx_mask_vec b,rx_mask_rng* r){
    const rx_mask_vec x=rx_vec_xor(a,b);
    rx_mask_vec p=x,g=rx_vec_and(a,b,r);
    for(unsigned n=1;n<=32;n<<=1){
        g=rx_vec_xor(g,rx_vec_and(p,rx_vec_left(g,n),r));
        if(n<32)p=rx_vec_and(p,rx_vec_left(p,n),r);
    }
    return rx_vec_xor(x,rx_vec_left(g,1));
}
static inline rx_mask_vec rx_vec_mul_low(rx_mask_vec a,rx_mask_vec b,rx_mask_rng* r){
    rx_mask_vec partial[32];
    const __m256i low=_mm256_set1_epi64x(0xffffffffLL),one=_mm256_set1_epi64x(1),zero=_mm256_setzero_si256();
    for(unsigned i=0;i<3;++i)a.s[i]=_mm256_and_si256(a.s[i],low);
    for(unsigned bit=0;bit<32;++bit){
        rx_mask_vec select;
        const __m256i shift=_mm256_set1_epi64x(bit);
        for(unsigned i=0;i<3;++i)select.s[i]=_mm256_sub_epi64(zero,
            _mm256_and_si256(one,_mm256_srlv_epi64(b.s[i],shift)));
        partial[bit]=rx_vec_left(rx_vec_and(a,select,r),bit);
    }
    unsigned count=32;
    while(count>2){
        const rx_mask_vec x=partial[--count],y=partial[--count],z=partial[--count];
        const rx_mask_vec xy=rx_vec_xor(x,y);
        const rx_mask_vec c0=rx_vec_and(x,y,r),c1=rx_vec_and(xy,z,r);
        partial[count++]=rx_vec_xor(xy,z);
        partial[count++]=rx_vec_left(rx_vec_xor(c0,c1),1);
    }
    const rx_mask_vec result=rx_vec_add(partial[0],partial[1],r);
    rx_secure_wipe(partial,sizeof(partial));
    return result;
}
static inline rx_mask_vec rx_vec_blamka(rx_mask_vec a,rx_mask_vec b,rx_mask_rng* r){
    const rx_mask_vec prod=rx_vec_mul_low(a,b,r);
    return rx_vec_add(rx_vec_add(a,b,r),rx_vec_left(prod,1),r);
}
static inline void rx_vec_g(rx_mask_vec* a,rx_mask_vec* b,rx_mask_vec* c,rx_mask_vec* d,rx_mask_rng* r){
    *a=rx_vec_blamka(*a,*b,r);*d=rx_vec_ror(rx_vec_xor(*d,*a),32);
    *c=rx_vec_blamka(*c,*d,r);*b=rx_vec_ror(rx_vec_xor(*b,*c),24);
    *a=rx_vec_blamka(*a,*b,r);*d=rx_vec_ror(rx_vec_xor(*d,*a),16);
    *c=rx_vec_blamka(*c,*d,r);*b=rx_vec_ror(rx_vec_xor(*b,*c),63);
}
static inline rx_mask_vec rx_vec_load(const rx_mask_word* words,const unsigned k[4]){
    rx_mask_vec x;
    for(unsigned i=0;i<3;++i)x.s[i]=rx_vec_word(words[k[0]].s[i],words[k[1]].s[i],
                                              words[k[2]].s[i],words[k[3]].s[i]);
    return x;
}
static inline void rx_vec_store(rx_mask_word* words,const unsigned k[4],rx_mask_vec x){
    uint64_t lane[4];
    for(unsigned i=0;i<3;++i){
        _mm256_storeu_si256((__m256i*)lane,x.s[i]);
        for(unsigned j=0;j<4;++j)words[k[j]].s[i]=lane[j];
    }
    rx_secure_wipe(lane,sizeof(lane));
}
static inline void rx_mask_round_avx2(rx_mask_word* words,const unsigned k[16],rx_mask_rng* r){
    for(unsigned phase=0;phase<2;++phase){
        unsigned b[4],c[4],d[4];
        for(unsigned i=0;i<4;++i){
            b[i]=k[4+((i+phase)&3)];c[i]=k[8+((i+2*phase)&3)];d[i]=k[12+((i+3*phase)&3)];
        }
        rx_mask_vec x0=rx_vec_load(words,k),x1=rx_vec_load(words,b),
                    x2=rx_vec_load(words,c),x3=rx_vec_load(words,d);
        rx_vec_g(&x0,&x1,&x2,&x3,r);
        rx_vec_store(words,k,x0);rx_vec_store(words,b,x1);
        rx_vec_store(words,c,x2);rx_vec_store(words,d,x3);
        rx_secure_wipe(&x0,sizeof(x0));rx_secure_wipe(&x1,sizeof(x1));
        rx_secure_wipe(&x2,sizeof(x2));rx_secure_wipe(&x3,sizeof(x3));
    }
}
#endif
