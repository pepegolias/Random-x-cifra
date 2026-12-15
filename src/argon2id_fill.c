#include "argon2_vector_clear.h"
#include "argon2_public_traffic.h"
#include <cpuid.h>
/*
Copyright (c) 2018-2019, tevador <tevador@gmail.com>

All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
	* Redistributions of source code must retain the above copyright
	  notice, this list of conditions and the following disclaimer.
	* Redistributions in binary form must reproduce the above copyright
	  notice, this list of conditions and the following disclaimer in the
	  documentation and/or other materials provided with the distribution.
	* Neither the name of the copyright holder nor the
	  names of its contributors may be used to endorse or promote products
	  derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/* Original code from Argon2 reference source code package used under CC0 Licence
 * https://github.com/P-H-C/phc-winner-argon2
 * Copyright 2015
 * Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson, and Samuel Neves
*/

#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include "argon2.h"
#include "argon2_core.h"
#include "secure_memory.h"
#ifdef RX_MASKED_ARGON2
#include "argon2id_masked_avx2.h"
#else
typedef struct rx_mask_rng rx_mask_rng;
#endif

#include "blake2/blamka-round-avx2.h"
#include "blake2/blake2-impl.h"
#include "blake2/blake2.h"

/* Position each vector within the uint64_t array before the unaligned access. */
enum { AVX2_WORDS_PER_VECTOR = sizeof(__m256i) / sizeof(uint64_t) };
typedef char argon2_block_must_fit_avx2_vectors[
    sizeof(__m256i) == AVX2_WORDS_PER_VECTOR * sizeof(uint64_t) &&
    ARGON2_HWORDS_IN_BLOCK * AVX2_WORDS_PER_VECTOR == ARGON2_QWORDS_IN_BLOCK ? 1 : -1];

static inline __m256i load_block_vector(const block* b, unsigned int index) {
    return _mm256_loadu_si256((const __m256i*)(b->v + index * AVX2_WORDS_PER_VECTOR));
}

static inline void store_block_vector(block* b, unsigned int index, __m256i value) {
    _mm256_storeu_si256((__m256i*)(b->v + index * AVX2_WORDS_PER_VECTOR), value);
}

int rx_argon2id_masked_enabled(void) {
#ifdef RX_MASKED_ARGON2
    return 1;
#else
    return 0;
#endif
}

/* Timing diversification only. PRNG and arithmetic consume no secret data.
 * Keep this inline and bounded; it does not mask SIMD register values. */
static inline void public_jitter(uint32_t* seed) {
    uint32_t x=*seed;
    if (!x) return; /* raw reference/standalone callers without a schedule */
    x^=x<<13; x^=x>>17; x^=x<<5;
    *seed=x;
    volatile uint32_t scratch=x;
    for(unsigned n=0;n<(x&7u);++n) scratch=(scratch<<3)^0x5a5a5a5au;
}

#ifdef RX_MASKED_ARGON2
// Enter the shares before the first round; combine only at the block boundary.
static void masked_block(__m256i* state,__m256i* feed,block* out,uint32_t* jitter,rx_mask_rng* rng) {
    rx_mask_word shares[ARGON2_QWORDS_IN_BLOCK], feed_shares[ARGON2_QWORDS_IN_BLOCK];
    unsigned indices[16];
    for(unsigned i=0;i<ARGON2_QWORDS_IN_BLOCK;++i) {
        uint64_t s,t;
        memcpy(&s,(const unsigned char*)state+i*sizeof(s),sizeof(s));
        memcpy(&t,(const unsigned char*)feed+i*sizeof(t),sizeof(t));
        shares[i]=rx_mask_split(s,rng);
        feed_shares[i]=rx_mask_split(t,rng);
    }
    rx_secure_wipe(state,sizeof(out->v));
    rx_secure_wipe(feed,sizeof(out->v));
    for(unsigned row=0;row<8;++row){
        for(unsigned i=0;i<16;++i)indices[i]=row*16+i;
        rx_mask_round_avx2(shares,indices,rng);
    }
    public_jitter(jitter);
    for(unsigned col=0;col<8;++col){
        for(unsigned i=0;i<16;++i)indices[i]=(i/2)*16+2*col+(i&1);
        rx_mask_round_avx2(shares,indices,rng);
    }
    for(unsigned i=0;i<ARGON2_QWORDS_IN_BLOCK;++i)
        out->v[i]=rx_mask_join(rx_mask_xor(shares[i],feed_shares[i]));
    rx_secure_wipe(shares,sizeof(shares));
    rx_secure_wipe(feed_shares,sizeof(feed_shares));
}
#endif

static void fill_state(__m256i* state, const block* ref_block,
	block* next_block, int with_xor, uint32_t* jitter, rx_mask_rng* rng) {
	__m256i block_XY[ARGON2_HWORDS_IN_BLOCK];
	unsigned int i;

	if (with_xor) {
		for (i = 0; i < ARGON2_HWORDS_IN_BLOCK; i++) {
			state[i] = _mm256_xor_si256(
				state[i], load_block_vector(ref_block, i));
			block_XY[i] = _mm256_xor_si256(
				state[i], load_block_vector(next_block, i));
		}
	}
	else {
		for (i = 0; i < ARGON2_HWORDS_IN_BLOCK; i++) {
			block_XY[i] = state[i] = _mm256_xor_si256(
				state[i], load_block_vector(ref_block, i));
		}
	}

#ifdef RX_MASKED_ARGON2
    masked_block(state,block_XY,next_block,jitter,rng);
#else
    (void)rng;

	for (i = 0; i < 4; ++i) {
		BLAKE2_ROUND_1(state[8 * i + 0], state[8 * i + 4], state[8 * i + 1], state[8 * i + 5],
			state[8 * i + 2], state[8 * i + 6], state[8 * i + 3], state[8 * i + 7]);
	}

	public_jitter(jitter);
	for (i = 0; i < 4; ++i) {
		BLAKE2_ROUND_2(state[0 + i], state[4 + i], state[8 + i], state[12 + i],
			state[16 + i], state[20 + i], state[24 + i], state[28 + i]);
	}

	for (i = 0; i < ARGON2_HWORDS_IN_BLOCK; i++) {
		state[i] = _mm256_xor_si256(state[i], block_XY[i]);
		store_block_vector(next_block, i, state[i]);
	}
    rx_secure_wipe(block_XY, sizeof(block_XY));
#endif
}

static void fill_block(const block* prev,const block* ref,block* next,int with_xor,uint32_t* jitter,rx_mask_rng* rng,int wide){
    __m256i state[ARGON2_HWORDS_IN_BLOCK];
    for(unsigned i=0;i<ARGON2_HWORDS_IN_BLOCK;++i)
        state[i]=load_block_vector(prev, i);
    fill_state(state,ref,next,with_xor,jitter,rng);
    rx_secure_wipe(state, sizeof(state));
    rx_argon_vector_clear(wide);
}

/* Argon2id addressing shared by the cache and standalone Argon2id calls. */
static void next_addresses(block *address, block *input, const block *zero, uint32_t* jitter,rx_mask_rng* rng,int wide) {
    ++input->v[6];
    fill_block(zero, input, address, 0, jitter, rng,wide);
    fill_block(zero, address, address, 0, jitter, rng,wide);
}

/* Do not let compiler branches select the transient load address. CMP/SBB
 * gives an all-ones mask iff i < n. Keep invalid input fatal to the slice. */
static inline uint64_t range_mask(uint64_t i,uint64_t n){
    uint64_t mask;
    __asm__ __volatile__("cmpq %[n],%[i]; sbbq %[m],%[m]"
        : [m] "=&r"(mask) : [n] "r"(n), [i] "r"(i) : "cc");
    return mask;
}
static int has_clwb(void){
    unsigned a,b,c,d;
    return __get_cpuid_count(7,0,&a,&b,&c,&d) && (b&(1u<<24));
}
__attribute__((target("clwb"))) static void writeback_public(const void* p){_mm_clwb((void*)p);}
static inline void decoy(volatile uint64_t* page0,volatile uint64_t* page1,
                         uint32_t ordinal,uint32_t public_phase,int clwb){
    const unsigned a=rx_traffic_offset(ordinal,public_phase);
    const unsigned b=rx_traffic_offset(ordinal,public_phase+23u);
    // Only public scratch is flushed or written back. Never CLWB a key or
    // intentionally push a real Argon2id block out to the memory bus.
    _mm_clflush((const void*)(page0+a));
    _mm_clflush((const void*)(page1+b));
    _mm_mfence();
    const uint64_t fetched0=page0[a], fetched1=page1[b];
    page1[b]=fetched0^fetched1^ordinal;
    if(clwb)writeback_public((const void*)(page1+b));
    else _mm_clflush((const void*)(page1+b));
    _mm_sfence();
}
int rx_argon2id_fill_segment_avx2(const argon2_instance_t *instance,
	argon2_position_t position) {
	block *ref_block = NULL, *curr_block = NULL;
	block address_block, input_block, zero_block;
	uint64_t pseudo_rand, ref_index, ref_lane;
	uint32_t prev_offset, curr_offset;
	uint32_t starting_index;
	uint32_t jitter=position.public_jitter_seed;
#ifdef RX_MASKED_ARGON2
    rx_mask_rng masks;
    masks.next=RX_MASK_WORDS;
    rx_mask_rng* rng=&masks;
    const uint32_t check_every=1; // a single masked block is expensive
#else
    rx_mask_rng* rng=NULL;
    const uint32_t check_every=64;
#endif
	uint32_t i;

    // GCC/Clang's feature query includes the OS xstate enabling bits.
    const int wide=__builtin_cpu_supports("avx512f")!=0;
    if (!instance || !instance->memory || !instance->lanes ||
        instance->segment_length<2 || position.lane>=instance->lanes ||
        position.pass>=instance->passes || position.slice>=4 || instance->graph_profile>1 ||
        (uint64_t)instance->segment_length*4!=instance->lane_length ||
        (uint64_t)instance->lane_length*instance->lanes!=instance->memory_blocks)
        {rx_argon_vector_clear(wide);return -1;}
    int result=0;

    if (instance->cancel_check && instance->cancel_check(instance->cancel_context))
        goto cleanup;
    const int independent = position.pass == 0 && position.slice < 2;
    __attribute__((aligned(4096))) uint64_t public_pages[2][512];
    const int clwb=independent?0:has_clwb();
    if(!independent&&!instance->coverage)memset(public_pages,0,sizeof(public_pages));
    if (independent) {
        memset(&address_block, 0, sizeof(address_block));
        memset(&input_block, 0, sizeof(input_block));
        memset(&zero_block, 0, sizeof(zero_block));
        input_block.v[0] = position.pass;
        input_block.v[1] = position.lane;
        input_block.v[2] = position.slice;
        input_block.v[3] = instance->memory_blocks;
        input_block.v[4] = instance->passes;
        input_block.v[5] = Argon2_id;
    }
	starting_index = 0;

	if ((0 == position.pass) && (0 == position.slice)) {
		starting_index = 2; /* we have already generated the first two blocks */
        if (independent) next_addresses(&address_block, &input_block, &zero_block, &jitter, rng,wide);
	}

	/* Offset of the current block */
	curr_offset = position.lane * instance->lane_length +
		position.slice * instance->segment_length + starting_index;

	if (0 == curr_offset % instance->lane_length) {
		/* Last block in this lane */
		prev_offset = curr_offset + instance->lane_length - 1;
	}
	else {
		/* Previous block */
		prev_offset = curr_offset - 1;
	}

	for (i = starting_index; i < instance->segment_length;
		++i, ++curr_offset, ++prev_offset) {
        /* Check every block in the masked build, or every 64 otherwise. */
        if (i != starting_index && (i - starting_index) % check_every == 0 &&
            instance->cancel_check && instance->cancel_check(instance->cancel_context))
            goto cleanup;
        _mm_lfence(); // do not speculate across the block transition
		/*1.1 Rotating prev_offset if needed */
		if (curr_offset % instance->lane_length == 1) {
			prev_offset = curr_offset - 1;
		}

		/* 1.2 Computing the index of the reference block */
		/* 1.2.1 Taking pseudo-random value from the previous block */
        const uint64_t prev_mask=range_mask(prev_offset,instance->memory_blocks);
        const uint64_t curr_mask=range_mask(curr_offset,instance->memory_blocks);
        if (!(prev_mask&curr_mask)) {result=-1;goto cleanup;}
        const uint64_t safe_prev=prev_offset&prev_mask;
        const uint64_t safe_curr=curr_offset&curr_mask;
        if (independent) {
            if (i % ARGON2_ADDRESSES_IN_BLOCK == 0)
                next_addresses(&address_block, &input_block, &zero_block, &jitter, rng,wide);
            pseudo_rand = address_block.v[i % ARGON2_ADDRESSES_IN_BLOCK];
        } else {
            uint64_t* const* cover=instance->coverage;
            decoy(cover?cover[2u*position.lane]:public_pages[0],
                  cover?cover[2u*position.lane+1]:public_pages[1],i,position.public_jitter_seed,clwb);
            pseudo_rand = rx_matrix_block(instance,(uint32_t)safe_prev)->v[0];
        }

		/* 1.2.2 Computing the lane of the reference block */
		ref_lane = ((pseudo_rand >> 32)) % instance->lanes;

		if ((position.pass == 0) && (position.slice == 0)) {
			/* Can not reference other lanes yet */
			ref_lane = position.lane;
		}

		/* 1.2.3 Computing the number of possible reference block within the
		 * lane.
		 */
		position.index = i;
		ref_index = randomx_argon2_index_alpha(instance, &position, pseudo_rand & 0xFFFFFFFF,
			ref_lane == position.lane);

		/* 2 Creating a new block */
        const uint64_t lane_mask=range_mask(ref_lane,instance->lanes);
        const uint64_t ref_mask=range_mask(ref_index,instance->lane_length);
        if (!(lane_mask&ref_mask)) {result=-1;goto cleanup;}
        ref_block=rx_matrix_block(instance,(uint32_t)(instance->lane_length*(ref_lane&lane_mask)+(ref_index&ref_mask)));
        curr_block=rx_matrix_block(instance,(uint32_t)safe_curr);
        uint64_t ancestry=0;
        if(instance->graph_profile)
            ancestry=ref_block->v[127]*UINT64_C(0x9e3779b97f4a7c15)+
                     rx_matrix_block(instance,(uint32_t)safe_prev)->v[0]*UINT64_C(0xd6e8feb86659fd93)+ref_block->v[0];
		if (ARGON2_VERSION_10 == instance->version) {
			/* version 1.2.1 and earlier: overwrite, not XOR */
			fill_block(rx_matrix_block(instance,(uint32_t)safe_prev), ref_block, curr_block, 0, &jitter, rng,wide);
		}
		else {
			if (0 == position.pass) {
				fill_block(rx_matrix_block(instance,(uint32_t)safe_prev), ref_block,
					curr_block, 0, &jitter, rng,wide);
			}
			else {
				fill_block(rx_matrix_block(instance,(uint32_t)safe_prev), ref_block,
					curr_block, 1, &jitter, rng,wide);
			}
		}
        if(instance->graph_profile){
            // Feed a 64-bit weighted ancestry checksum into the block state.
            // This is a deterministic dependency, not an authenticity tag.
            curr_block->v[127]^=ancestry;
        }
        _mm_lfence();
	}
    if (instance->cancel_check) instance->cancel_check(instance->cancel_context);
cleanup:
#ifdef RX_MASKED_ARGON2
    rx_secure_wipe(rng,sizeof(*rng));
#endif
    rx_secure_wipe(&address_block, sizeof(address_block));
    rx_secure_wipe(&input_block, sizeof(input_block));
    rx_secure_wipe(&zero_block, sizeof(zero_block));
    __attribute__((aligned(64))) uint8_t saved[512];
    rx_argon_vector_clear(wide);
    if(rx_argon_vector_check_xmm(saved))result=-1;
    rx_argon_vector_clear(wide);
    return result;
}
