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

static void fill_state(__m256i* state, const block* ref_block,
	block* next_block, int with_xor) {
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

	for (i = 0; i < 4; ++i) {
		BLAKE2_ROUND_1(state[8 * i + 0], state[8 * i + 4], state[8 * i + 1], state[8 * i + 5],
			state[8 * i + 2], state[8 * i + 6], state[8 * i + 3], state[8 * i + 7]);
	}

	for (i = 0; i < 4; ++i) {
		BLAKE2_ROUND_2(state[0 + i], state[4 + i], state[8 + i], state[12 + i],
			state[16 + i], state[20 + i], state[24 + i], state[28 + i]);
	}

	for (i = 0; i < ARGON2_HWORDS_IN_BLOCK; i++) {
		state[i] = _mm256_xor_si256(state[i], block_XY[i]);
		store_block_vector(next_block, i, state[i]);
	}
    rx_secure_wipe(block_XY, sizeof(block_XY));
}

static void fill_block(const block* prev,const block* ref,block* next,int with_xor){
    __m256i state[ARGON2_HWORDS_IN_BLOCK];
    for(unsigned i=0;i<ARGON2_HWORDS_IN_BLOCK;++i)
        state[i]=load_block_vector(prev, i);
    fill_state(state,ref,next,with_xor);
    rx_secure_wipe(state, sizeof(state));
}

/* Argon2id addressing shared by the cache and standalone Argon2id calls. */
static void next_addresses(block *address, block *input, const block *zero) {
    ++input->v[6];
    fill_block(zero, input, address, 0);
    fill_block(zero, address, address, 0);
}

void rx_argon2id_fill_segment_avx2(const argon2_instance_t *instance,
	argon2_position_t position) {
	block *ref_block = NULL, *curr_block = NULL;
	block address_block, input_block, zero_block;
	uint64_t pseudo_rand, ref_index, ref_lane;
	uint32_t prev_offset, curr_offset;
	uint32_t starting_index;
	uint32_t i;

	if (instance == NULL) {
		return;
	}

    if (instance->cancel_check && instance->cancel_check(instance->cancel_context))
        goto cleanup;
    const int independent = position.pass == 0 && position.slice < 2;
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
        if (independent) next_addresses(&address_block, &input_block, &zero_block);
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
        /* At most 64 completed blocks between cooperative observer checks. */
        if (i != starting_index && (i - starting_index) % 64 == 0 &&
            instance->cancel_check && instance->cancel_check(instance->cancel_context))
            goto cleanup;
		/*1.1 Rotating prev_offset if needed */
		if (curr_offset % instance->lane_length == 1) {
			prev_offset = curr_offset - 1;
		}

		/* 1.2 Computing the index of the reference block */
		/* 1.2.1 Taking pseudo-random value from the previous block */
        if (independent) {
            if (i % ARGON2_ADDRESSES_IN_BLOCK == 0)
                next_addresses(&address_block, &input_block, &zero_block);
            pseudo_rand = address_block.v[i % ARGON2_ADDRESSES_IN_BLOCK];
        } else {
            pseudo_rand = instance->memory[prev_offset].v[0];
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
		ref_block =
			instance->memory + instance->lane_length * ref_lane + ref_index;
		curr_block = instance->memory + curr_offset;
		if (ARGON2_VERSION_10 == instance->version) {
			/* version 1.2.1 and earlier: overwrite, not XOR */
			fill_block(instance->memory + prev_offset, ref_block, curr_block, 0);
		}
		else {
			if (0 == position.pass) {
				fill_block(instance->memory + prev_offset, ref_block,
					curr_block, 0);
			}
			else {
				fill_block(instance->memory + prev_offset, ref_block,
					curr_block, 1);
			}
		}
	}
    if (instance->cancel_check) instance->cancel_check(instance->cancel_context);
cleanup:
    rx_secure_wipe(&address_block, sizeof(address_block));
    rx_secure_wipe(&input_block, sizeof(input_block));
    rx_secure_wipe(&zero_block, sizeof(zero_block));
}
