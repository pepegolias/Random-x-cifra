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

#include <new>
#include <algorithm>
#include <stdexcept>
#include <cstring>
#include <limits>
#include <cstring>
#include <cassert>

#include "common.hpp"
#include "dataset.hpp"
#include "virtual_memory.h"
#include "superscalar.hpp"
#include "argon2_generator.hpp"
#include "reciprocal.h"
#include "blake2/endian.h"
#include "argon2.h"
#include "argon2_core.h"
#include "argon2id_hash.hpp"
#include "cpu_hardening.hpp"
#include "platform_dma.hpp"
#include "dma_watch.hpp"
#include "memory_pool.hpp"
#include "secure_memory.h"
#include <type_traits>
#include "jit_compiler.hpp"
#include "intrin_portable.h"

static_assert(RANDOMX_ARGON_MEMORY % (RANDOMX_ARGON_LANES * ARGON2_SYNC_POINTS) == 0, "RANDOMX_ARGON_MEMORY - invalid value");
static_assert(ARGON2_BLOCK_SIZE == randomx::ArgonBlockSize, "Unpexpected value of ARGON2_BLOCK_SIZE");
static_assert(RANDOMX_ARGON_MEMORY>=65536 && RANDOMX_ARGON_ITERATIONS>=4 && RANDOMX_ARGON_LANES>=1,"Cache below security floor");

extern "C" void rx_argon2id_fill_segment(const argon2_instance_t*,argon2_position_t);

namespace randomx {

	template<class Allocator>
	void deallocCache(randomx_cache* cache) {
		if (cache->memory != nullptr)
			Allocator::freeMemory(cache->memory, CacheSize);
		if (cache->jit != nullptr)
			delete cache->jit;
	}

	template void deallocCache<DefaultAllocator>(randomx_cache* cache);
	template void deallocCache<LargePageAllocator>(randomx_cache* cache);

	void invalidateCache(randomx_cache* cache) noexcept {
		static_assert(std::is_trivially_copyable<SuperscalarProgramList>::value,
			"Cache program wipe requires trivial storage");
		rx_secure_wipe(cache->memory, CacheSize);
		rx_secure_wipe(&cache->programs, sizeof(cache->programs));
		if (!cache->reciprocalCache.empty())
			rx_secure_wipe(cache->reciprocalCache.data(),
				cache->reciprocalCache.size() * sizeof(uint64_t));
		cache->reciprocalCache.clear();
		if (!cache->cacheKey.empty())
			rx_secure_wipe(&cache->cacheKey[0], cache->cacheKey.size());
		cache->cacheKey.clear();
		if (cache->jit && !cache->jitInvalidated) {
			cache->jitInvalidated = true;
			cache->jit->invalidate();
		}
	}

	void initCache(randomx_cache* cache, const void* key, size_t keySize) {
		const int dma_status = rx_dma_preflight();
		if (dma_status) throw std::runtime_error(rx_dma_error_message(dma_status));
		try {
		// Keep one observer alive across initialization, fill and superscalar
		// generation. The fill's own fallback observer remains independent.
		std::unique_ptr<rxplatform::DmaWatch> local_monitor;
		if (!rxargon::Operation::current())
			local_monitor.reset(new rxplatform::DmaWatch());
		const auto check_dma = [&]() {
			if (local_monitor) local_monitor->check();
			else rxargon::Operation::check_current_dma();
		};
		check_dma();
		uint32_t memory_blocks, segment_length;
		argon2_instance_t instance{};
		argon2_context context;

		context.out = nullptr;
		context.outlen = 0;
		context.pwd = CONST_CAST(uint8_t *)key;
		context.pwdlen = (uint32_t)keySize;
		context.salt = CONST_CAST(uint8_t *)RANDOMX_ARGON_SALT;
		context.saltlen = (uint32_t)randomx::ArgonSaltSize;
		context.secret = NULL;
		context.secretlen = 0;
		context.ad = NULL;
		context.adlen = 0;
		if(const auto* binding=rxargon::binding()) {
			context.ad=const_cast<uint8_t*>(binding->header);
			context.adlen=uint32_t(binding->header_size);
		}
		context.t_cost = RANDOMX_ARGON_ITERATIONS;
		context.m_cost = RANDOMX_ARGON_MEMORY;
		context.lanes = rxargon::binding()?rxargon::binding()->cache_lanes:RANDOMX_ARGON_LANES;
		context.threads = context.lanes;
		context.allocate_cbk = NULL;
		context.free_cbk = NULL;
		context.flags = ARGON2_DEFAULT_FLAGS;
		context.version = ARGON2_VERSION_NUMBER;

		int inputsValid = randomx_argon2_validate_inputs(&context);
		assert(inputsValid == ARGON2_OK);

		/* 2. Align memory size */
		/* Minimum memory_blocks = 8L blocks, where L is the number of lanes */
		memory_blocks = context.m_cost;

		segment_length = memory_blocks / (context.lanes * ARGON2_SYNC_POINTS);
        memory_blocks = segment_length * context.lanes * ARGON2_SYNC_POINTS;
        // RandomX addresses the whole fixed-size cache. Define the RFC rounding tail.
        std::memset(cache->memory + size_t(memory_blocks)*1024,0,
                    size_t(RANDOMX_ARGON_MEMORY-memory_blocks)*1024);

		instance.version = context.version;
		instance.memory = NULL;
		instance.passes = context.t_cost;
		instance.memory_blocks = memory_blocks;
		instance.segment_length = segment_length;
		instance.lane_length = segment_length * ARGON2_SYNC_POINTS;
		instance.lanes = context.lanes;
		instance.threads = context.threads;
		instance.type = Argon2_id;
		instance.memory = (block*)cache->memory;
		instance.impl = rx_argon2id_fill_segment;

		if (instance.threads > instance.lanes) {
			instance.threads = instance.lanes;
		}

		/* 3. Initialization: Hashing inputs, allocating memory, filling first
		 * blocks
		 */
		rxargon::initialize_bound(&instance, &context);
		check_dma();

		rxargon::fill_parallel(instance);
		check_dma();

		// clear() changes size but retains storage; erase the previous
		// generation before shortening it so failure cannot hide its tail.
		if (!cache->reciprocalCache.empty())
			rx_secure_wipe(cache->reciprocalCache.data(),
				cache->reciprocalCache.size() * sizeof(uint64_t));
		cache->reciprocalCache.clear();
		randomx::Argon2Generator gen(key, keySize);
		for (int i = 0; i < RANDOMX_CACHE_ACCESSES; ++i) {
			check_dma();
			randomx::generateSuperscalar(cache->programs[i], gen);
			for (unsigned j = 0; j < cache->programs[i].getSize(); ++j) {
				auto& instr = cache->programs[i](j);
				if ((SuperscalarInstructionType)instr.opcode == SuperscalarInstructionType::IMUL_RCP) {
					auto rcp = randomx_reciprocal(instr.getImm32());
					instr.setImm32(cache->reciprocalCache.size());
					cache->reciprocalCache.push_back(rcp);
				}
			}
			check_dma();
		}
		check_dma();
		} catch (...) {
			// No fill worker survives fill_parallel's exception boundary.
			// Invalidate the old key/program marker as well as partial output,
			// so a failed refresh cannot later reuse a cache with that old key.
			invalidateCache(cache);
			throw;
		}
	}

	constexpr uint64_t superscalarMul0 = 6364136223846793005ULL;
	constexpr uint64_t superscalarAdd1 = 9298411001130361340ULL;
	constexpr uint64_t superscalarAdd2 = 12065312585734608966ULL;
	constexpr uint64_t superscalarAdd3 = 9306329213124626780ULL;
	constexpr uint64_t superscalarAdd4 = 5281919268842080866ULL;
	constexpr uint64_t superscalarAdd5 = 10536153434571861004ULL;
	constexpr uint64_t superscalarAdd6 = 3398623926847679864ULL;
	constexpr uint64_t superscalarAdd7 = 9549104520008361294ULL;

	static inline uint8_t* getMixBlock(uint64_t registerValue, uint8_t *memory) {
		constexpr uint32_t mask = CacheSize / CacheLineSize - 1;
		return memory + (registerValue & mask) * CacheLineSize;
	}

	void initDatasetItem(randomx_cache* cache, uint8_t* out, uint64_t itemNumber) {
		int_reg_t rl[8];
		uint8_t* mixBlock;
		uint64_t registerValue = itemNumber;
		rl[0] = (itemNumber + 1) * superscalarMul0;
		rl[1] = rl[0] ^ superscalarAdd1;
		rl[2] = rl[0] ^ superscalarAdd2;
		rl[3] = rl[0] ^ superscalarAdd3;
		rl[4] = rl[0] ^ superscalarAdd4;
		rl[5] = rl[0] ^ superscalarAdd5;
		rl[6] = rl[0] ^ superscalarAdd6;
		rl[7] = rl[0] ^ superscalarAdd7;
		for (unsigned i = 0; i < RANDOMX_CACHE_ACCESSES; ++i) {
			mixBlock = getMixBlock(registerValue, cache->memory);
			rx_prefetch_nta(mixBlock);
			SuperscalarProgram& prog = cache->programs[i];

			executeSuperscalar(rl, prog, &cache->reciprocalCache);

			for (unsigned q = 0; q < 8; ++q)
				rl[q] ^= load64_native(mixBlock + 8 * q);

			registerValue = rl[prog.getAddressRegister()];
		}

		memcpy(out, &rl, CacheLineSize);
	}

	void initDataset(randomx_cache* cache, uint8_t* dataset, uint32_t startItem, uint32_t endItem) {
		if (endItem <= startItem) return;
		const uint64_t itemCount = uint64_t(endItem) - startItem;
		if (itemCount > std::numeric_limits<size_t>::max() / CacheLineSize)
			throw std::runtime_error("Dataset DMA range is too large");
		uint8_t* const rangeStart = dataset;
		const size_t rangeBytes = size_t(itemCount) * CacheLineSize;
		try {
			std::unique_ptr<rxplatform::DmaWatch> local_monitor;
			if (!rxargon::Operation::current())
				local_monitor.reset(new rxplatform::DmaWatch());
			const auto check_dma = [&]() {
				if (local_monitor) local_monitor->check();
				else rxargon::Operation::check_current_dma();
			};
			// Subscribe before rechecking platform state, then drain events.
			const int dma_status = rx_dma_preflight();
			if (dma_status) throw std::runtime_error(rx_dma_error_message(dma_status));
			check_dma();
			constexpr uint32_t checkItems = 64; // at most 4 KiB output per check
			for (uint32_t itemNumber = startItem; itemNumber < endItem;
				++itemNumber, dataset += CacheLineSize) {
				initDatasetItem(cache, dataset, itemNumber);
				if ((uint64_t(itemNumber) - startItem + 1) % checkItems == 0)
					check_dma();
			}
			if (itemCount % checkItems != 0) check_dma();
		} catch (...) {
			// This function is sequential and owns only this requested range.
			// Other independently generated ranges and the cache stay intact.
			rx_secure_wipe(rangeStart, rangeBytes);
			throw;
		}
	}
}
