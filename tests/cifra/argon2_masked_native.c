#include "argon2id_masked.h"
#include <stdio.h>

static uint64_t plain(uint64_t a,uint64_t b) {
    return a+b+UINT64_C(2)*(a&UINT64_C(0xffffffff))*(b&UINT64_C(0xffffffff));
}
static uint64_t rotate(uint64_t x,unsigned n) {return (x>>n)|(x<<(64-n));}
int main(void) {
    const uint64_t v[]={0,1,UINT64_MAX,UINT64_C(0x8000000000000000),
        UINT64_C(0xffffffff),UINT64_C(0x100000000),
        UINT64_C(0xaaaaaaaaaaaaaaaa),UINT64_C(0x5555555555555555)};
    rx_mask_rng rng;
    rng.next=RX_MASK_WORDS;
    for(unsigned i=0;i<8;++i)for(unsigned j=0;j<8;++j){
        uint64_t a=v[i],b=v[j],c=v[(i+j)%8],d=v[(i+2*j)%8];
        rx_mask_word m[4];
        m[0]=rx_mask_split(a,&rng);m[1]=rx_mask_split(b,&rng);
        m[2]=rx_mask_split(c,&rng);m[3]=rx_mask_split(d,&rng);
        rx_mask_g(&m[0],&m[1],&m[2],&m[3],&rng);
        a=plain(a,b);d=rotate(d^a,32);
        c=plain(c,d);b=rotate(b^c,24);
        a=plain(a,b);d=rotate(d^a,16);
        c=plain(c,d);b=rotate(b^c,63);
        if(rx_mask_join(m[0])!=a||rx_mask_join(m[1])!=b||
           rx_mask_join(m[2])!=c||rx_mask_join(m[3])!=d){
            rx_secure_wipe(m,sizeof(m));rx_secure_wipe(&rng,sizeof(rng));
            fputs("FAIL native masked G vector\n",stderr);return 1;
        }
        rx_secure_wipe(m,sizeof(m));
    }
    rx_secure_wipe(&rng,sizeof(rng));
    puts("PASS: 64 native masked G vectors with fresh kernel randomness");
    return 0;
}
