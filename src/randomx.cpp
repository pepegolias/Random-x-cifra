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

#include "randomx.h"
#include "dataset.hpp"
#include "vm_interpreted.hpp"
#include "vm_interpreted_light.hpp"
#include "vm_compiled.hpp"
#include "vm_compiled_light.hpp"
#include "argon2id_hash.hpp"
#include "platform_dma.hpp"
#include "dma_watch.hpp"
#include "memory_pool.hpp"
#include "secure_memory.h"
#include <stdexcept>
#include <vector>
#include "cpu.hpp"
#include <cassert>
#include <limits>

#if defined(__SSE__) || defined(__SSE2__) || (defined(_M_IX86_FP) && (_M_IX86_FP > 0))
#define USE_CSR_INTRINSICS
#include <xmmintrin.h>
#else
#include <cfenv>
#endif

namespace {
class FloatStateGuard {
#ifdef USE_CSR_INTRINSICS
	unsigned int state = _mm_getcsr();
#else
	fenv_t state;
#endif
public:
	FloatStateGuard() {
#ifndef USE_CSR_INTRINSICS
		fegetenv(&state);
#endif
	}
	~FloatStateGuard() noexcept {
#ifdef USE_CSR_INTRINSICS
		_mm_setcsr(state);
#else
		fesetenv(&state);
#endif
	}
};

template<class Function>
void guardedVmCall(randomx_vm* machine, void* output, size_t outputSize, Function action) {
	FloatStateGuard floatState;
	try {
		machine->checkDma();
		action();
		machine->checkDma();
	} catch (...) {
		machine->invalidate();
		if (output && outputSize) rx_secure_wipe(output, outputSize);
		throw;
	}
}

void validateHashArguments(randomx_vm* machine, const void* input, size_t size,
	void* output, bool needsOutput) {
	if (!machine || (size && !input) || (needsOutput && !output))
		throw std::invalid_argument("Invalid VM hash arguments");
}
}

extern "C" {

	randomx_flags randomx_get_flags() {
		randomx_flags flags = RANDOMX_HAVE_COMPILER ? RANDOMX_FLAG_JIT : RANDOMX_FLAG_DEFAULT;
		randomx::Cpu cpu;
#ifdef RANDOMX_FORCE_SECURE
		if (flags == RANDOMX_FLAG_JIT) {
			flags |= RANDOMX_FLAG_SECURE;
		}
#endif
		if (HAVE_AES && cpu.hasAes()) {
			flags |= RANDOMX_FLAG_HARD_AES;
		}
		if (randomx_argon2_impl_avx2() != nullptr && cpu.hasAvx2()) {
			flags |= RANDOMX_FLAG_ARGON2_AVX2;
		}
		if (randomx_argon2_impl_ssse3() != nullptr && cpu.hasSsse3()) {
			flags |= RANDOMX_FLAG_ARGON2_SSSE3;
		}
		return flags;
	}

	randomx_cache *randomx_alloc_cache(randomx_flags flags) {
		randomx_cache *cache = nullptr;
		auto impl = randomx::selectArgonImpl(flags);
		if (impl == nullptr) {
			return cache;
		}

		try {
			cache = new randomx_cache();
			cache->argonImpl = impl;
			switch ((int)(flags & (RANDOMX_FLAG_JIT | RANDOMX_FLAG_LARGE_PAGES))) {
				case RANDOMX_FLAG_DEFAULT:
					cache->dealloc = &randomx::deallocCache<randomx::DefaultAllocator>;
					cache->jit = nullptr;
					cache->initialize = &randomx::initCache;
					cache->datasetInit = &randomx::initDataset;
					cache->memory = (uint8_t*)randomx::DefaultAllocator::allocMemory(randomx::CacheSize);
					break;

				case RANDOMX_FLAG_JIT:
					cache->dealloc = &randomx::deallocCache<randomx::DefaultAllocator>;
					cache->jit = new randomx::JitCompiler();
					cache->initialize = &randomx::initCacheCompile;
					cache->datasetInit = cache->jit->getDatasetInitFunc();
					cache->memory = (uint8_t*)randomx::DefaultAllocator::allocMemory(randomx::CacheSize);
					break;

				case RANDOMX_FLAG_LARGE_PAGES:
					cache->dealloc = &randomx::deallocCache<randomx::LargePageAllocator>;
					cache->jit = nullptr;
					cache->initialize = &randomx::initCache;
					cache->datasetInit = &randomx::initDataset;
					cache->memory = (uint8_t*)randomx::LargePageAllocator::allocMemory(randomx::CacheSize);
					break;

				case RANDOMX_FLAG_JIT | RANDOMX_FLAG_LARGE_PAGES:
					cache->dealloc = &randomx::deallocCache<randomx::LargePageAllocator>;
					cache->jit = new randomx::JitCompiler();
					cache->initialize = &randomx::initCacheCompile;
					cache->datasetInit = cache->jit->getDatasetInitFunc();
					cache->memory = (uint8_t*)randomx::LargePageAllocator::allocMemory(randomx::CacheSize);
					break;

				default:
					UNREACHABLE;
			}
		}
		catch (std::exception &ex) {
			if (cache != nullptr) {
				randomx_release_cache(cache);
				cache = nullptr;
			}
		}
		if (cache && cache->memory == nullptr) {
			randomx_release_cache(cache);
			cache = nullptr;
		}

		return cache;
	}

	void randomx_init_cache(randomx_cache *cache, const void *key, size_t keySize) {
		if (!cache || (keySize && !key) || keySize > std::numeric_limits<uint32_t>::max())
			throw std::invalid_argument("Invalid cache initialization key");
		if (!cache->memory || !cache->initialize || cache->jitInvalidated)
			throw std::invalid_argument("Cache initialization requires allocated storage and callback");
		try {
			std::unique_ptr<rxplatform::DmaWatch> local_monitor;
			if (!rxargon::Operation::current())
				local_monitor.reset(new rxplatform::DmaWatch());
			const auto check_dma = [&]() {
				if (local_monitor) local_monitor->check();
				else rxargon::Operation::check_current_dma();
			};
			const int dma_status = rx_dma_preflight();
			if (dma_status) throw std::runtime_error(rx_dma_error_message(dma_status));
			check_dma();
			rxsecure::String cacheKey;
			if (keySize) cacheKey.assign(static_cast<const char*>(key), keySize);
			if (cache->cacheKey != cacheKey || !cache->isInitialized()) {
				cache->initialize(cache, key, keySize);
				check_dma();
				// Assignment may shorten a retained allocation. Erase the old
				// key before clearing it so its tail cannot survive publication.
				if (!cache->cacheKey.empty())
					rx_secure_wipe(&cache->cacheKey[0], cache->cacheKey.size());
				cache->cacheKey.clear();
				cache->cacheKey = cacheKey;
			}
			check_dma();
		} catch (...) {
			randomx::invalidateCache(cache);
			throw;
		}
	}

	void *randomx_get_cache_memory(randomx_cache *cache) {
		assert(cache != nullptr);
		return cache->memory;
	}

	void randomx_release_cache(randomx_cache* cache) {
		assert(cache != nullptr);
		cache->dealloc(cache);
		delete cache;
	}

	randomx_dataset *randomx_alloc_dataset(randomx_flags flags) {

		//fail on 32-bit systems if DatasetSize is >= 4 GiB
		if (randomx::DatasetSize > std::numeric_limits<size_t>::max()) {
			return nullptr;
		}

		randomx_dataset *dataset = nullptr;

		try {
			dataset = new randomx_dataset();
			if (flags & RANDOMX_FLAG_LARGE_PAGES) {
				dataset->dealloc = &randomx::deallocDataset<randomx::LargePageAllocator>;
				dataset->memory = (uint8_t*)randomx::LargePageAllocator::allocMemory(randomx::DatasetSize);
			}
			else {
				dataset->dealloc = &randomx::deallocDataset<randomx::DefaultAllocator>;
				dataset->memory = (uint8_t*)randomx::DefaultAllocator::allocMemory(randomx::DatasetSize);
			}
		}
		catch (std::exception &ex) {
			if (dataset != nullptr) {
				randomx_release_dataset(dataset);
				dataset = nullptr;
			}
		}
		if (dataset && dataset->memory == nullptr) {
			randomx_release_dataset(dataset);
			dataset = nullptr;
		}

		return dataset;
	}

	constexpr unsigned long DatasetItemCount = randomx::DatasetSize / RANDOMX_DATASET_ITEM_SIZE;

	unsigned long randomx_dataset_item_count() {
		return DatasetItemCount;
	}

	void randomx_init_dataset(randomx_dataset *dataset, randomx_cache *cache, unsigned long startItem, unsigned long itemCount) {
		if (!dataset || !cache || startItem >= DatasetItemCount ||
			itemCount > DatasetItemCount - startItem)
			throw std::invalid_argument("Invalid dataset initialization range");
		if (itemCount == 0) return;
		if (!dataset->memory || !cache->datasetInit || !cache->isInitialized())
			throw std::invalid_argument("Dataset initialization requires an initialized cache and output");
		const size_t maxItems = std::numeric_limits<size_t>::max() / randomx::CacheLineSize;
		if (startItem > maxItems || itemCount > maxItems - startItem)
			throw std::invalid_argument("Dataset initialization range is too large");
		uint8_t* const rangeStart = dataset->memory + size_t(startItem) * randomx::CacheLineSize;
		const size_t rangeBytes = size_t(itemCount) * randomx::CacheLineSize;
		try {
			std::unique_ptr<rxplatform::DmaWatch> local_monitor;
			if (!rxargon::Operation::current())
				local_monitor.reset(new rxplatform::DmaWatch());
			const auto check_dma = [&]() {
				if (local_monitor) local_monitor->check();
				else rxargon::Operation::check_current_dma();
			};
			const int dma_status = rx_dma_preflight();
			if (dma_status) throw std::runtime_error(rx_dma_error_message(dma_status));
			check_dma();
			if (itemCount < 4) {
				uint8_t buf[randomx::CacheLineSize * 4];
				struct WipeTemporary {
					uint8_t* data;
					~WipeTemporary() noexcept { rx_secure_wipe(data, randomx::CacheLineSize * 4); }
				} wipe{buf};
				cache->datasetInit(cache, buf, startItem, startItem + 4);
				check_dma();
				memcpy(rangeStart, buf, rangeBytes);
			} else {
				const unsigned long fullItems = itemCount - itemCount % 4;
				for (unsigned long done = 0; done < fullItems; done += 4) {
					cache->datasetInit(cache, rangeStart + size_t(done) * randomx::CacheLineSize,
						startItem + done, startItem + done + 4);
					check_dma();
				}
				if (itemCount % 4) {
					const unsigned long tailStart = startItem + itemCount - 4;
					cache->datasetInit(cache, dataset->memory + size_t(tailStart) * randomx::CacheLineSize,
						tailStart, tailStart + 4);
					check_dma();
				}
			}
			check_dma();
		} catch (...) {
			// Cover all internal calls, including an already completed prefix.
			rx_secure_wipe(rangeStart, rangeBytes);
			throw;
		}
	}

	void *randomx_get_dataset_memory(randomx_dataset *dataset) {
		assert(dataset != nullptr);
		return dataset->memory;
	}

	void randomx_release_dataset(randomx_dataset *dataset) {
		assert(dataset != nullptr);
		dataset->dealloc(dataset);
		delete dataset;
	}

	randomx_vm *randomx_create_vm(randomx_flags flags, randomx_cache *cache, randomx_dataset *dataset) {
		assert(cache != nullptr || (flags & RANDOMX_FLAG_FULL_MEM));
		assert(cache == nullptr || cache->isInitialized());
		assert(dataset != nullptr || !(flags & RANDOMX_FLAG_FULL_MEM));

		randomx_vm *vm = nullptr;

		try {
			switch ((int)(flags & (RANDOMX_FLAG_FULL_MEM | RANDOMX_FLAG_JIT | RANDOMX_FLAG_HARD_AES | RANDOMX_FLAG_LARGE_PAGES))) {
				case RANDOMX_FLAG_DEFAULT:
					vm = new randomx::InterpretedLightVmDefault(flags);
					break;

				case RANDOMX_FLAG_FULL_MEM:
					vm = new randomx::InterpretedVmDefault(flags);
					break;

				case RANDOMX_FLAG_JIT:
					if (flags & RANDOMX_FLAG_SECURE) {
						vm = new randomx::CompiledLightVmDefaultSecure(flags);
					}
					else {
						vm = new randomx::CompiledLightVmDefault(flags);
					}
					break;

				case RANDOMX_FLAG_FULL_MEM | RANDOMX_FLAG_JIT:
					if (flags & RANDOMX_FLAG_SECURE) {
						vm = new randomx::CompiledVmDefaultSecure(flags);
					}
					else {
						vm = new randomx::CompiledVmDefault(flags);
					}
					break;

				case RANDOMX_FLAG_HARD_AES:
					vm = new randomx::InterpretedLightVmHardAes(flags);
					break;

				case RANDOMX_FLAG_FULL_MEM | RANDOMX_FLAG_HARD_AES:
					vm = new randomx::InterpretedVmHardAes(flags);
					break;

				case RANDOMX_FLAG_JIT | RANDOMX_FLAG_HARD_AES:
					if (flags & RANDOMX_FLAG_SECURE) {
						vm = new randomx::CompiledLightVmHardAesSecure(flags);
					}
					else {
						vm = new randomx::CompiledLightVmHardAes(flags);
					}
					break;

				case RANDOMX_FLAG_FULL_MEM | RANDOMX_FLAG_JIT | RANDOMX_FLAG_HARD_AES:
					if (flags & RANDOMX_FLAG_SECURE) {
						vm = new randomx::CompiledVmHardAesSecure(flags);
					}
					else {
						vm = new randomx::CompiledVmHardAes(flags);
					}
					break;

				case RANDOMX_FLAG_LARGE_PAGES:
					vm = new randomx::InterpretedLightVmLargePage(flags);
					break;

				case RANDOMX_FLAG_FULL_MEM | RANDOMX_FLAG_LARGE_PAGES:
					vm = new randomx::InterpretedVmLargePage(flags);
					break;

				case RANDOMX_FLAG_JIT | RANDOMX_FLAG_LARGE_PAGES:
					if (flags & RANDOMX_FLAG_SECURE) {
						vm = new randomx::CompiledLightVmLargePageSecure(flags);
					}
					else {
						vm = new randomx::CompiledLightVmLargePage(flags);
					}
					break;

				case RANDOMX_FLAG_FULL_MEM | RANDOMX_FLAG_JIT | RANDOMX_FLAG_LARGE_PAGES:
					if (flags & RANDOMX_FLAG_SECURE) {
						vm = new randomx::CompiledVmLargePageSecure(flags);
					}
					else {
						vm = new randomx::CompiledVmLargePage(flags);
					}
					break;

				case RANDOMX_FLAG_HARD_AES | RANDOMX_FLAG_LARGE_PAGES:
					vm = new randomx::InterpretedLightVmLargePageHardAes(flags);
					break;

				case RANDOMX_FLAG_FULL_MEM | RANDOMX_FLAG_HARD_AES | RANDOMX_FLAG_LARGE_PAGES:
					vm = new randomx::InterpretedVmLargePageHardAes(flags);
					break;

				case RANDOMX_FLAG_JIT | RANDOMX_FLAG_HARD_AES | RANDOMX_FLAG_LARGE_PAGES:
					if (flags & RANDOMX_FLAG_SECURE) {
						vm = new randomx::CompiledLightVmLargePageHardAesSecure(flags);
					}
					else {
						vm = new randomx::CompiledLightVmLargePageHardAes(flags);
					}
					break;

				case RANDOMX_FLAG_FULL_MEM | RANDOMX_FLAG_JIT | RANDOMX_FLAG_HARD_AES | RANDOMX_FLAG_LARGE_PAGES:
					if (flags & RANDOMX_FLAG_SECURE) {
						vm = new randomx::CompiledVmLargePageHardAesSecure(flags);
					}
					else {
						vm = new randomx::CompiledVmLargePageHardAes(flags);
					}
					break;

				default:
					UNREACHABLE;
			}

			vm->checkDma();

			if(cache != nullptr) {
				vm->setCache(cache);
				vm->cacheKey = cache->cacheKey;
			}

			if(dataset != nullptr)
				vm->setDataset(dataset);

			vm->allocate();
			vm->checkDma();
		}
		catch (std::exception &ex) {
			delete vm;
			vm = nullptr;
		}

		return vm;
	}

	void randomx_vm_set_cache(randomx_vm *machine, randomx_cache* cache) {
		if (!machine || !cache || !cache->isInitialized())
			throw std::invalid_argument("Invalid VM cache assignment");
		guardedVmCall(machine, nullptr, 0, [&]() {
			if (machine->cacheKey != cache->cacheKey || machine->getMemory() != cache->memory) {
				// basic_string assignment can retain the suffix of a longer key.
				// Erase the live value and retire its entire allocation BEFORE
				// publishing another generation. Swap only with an empty string:
				// swapping two short keys can leave key bytes beyond the new size.
				{
					rxsecure::String discarded;
					if (!machine->cacheKey.empty())
						rx_secure_wipe(&machine->cacheKey[0], machine->cacheKey.size());
					machine->cacheKey.swap(discarded);
				}
				machine->setCache(cache);
				machine->cacheKey = cache->cacheKey;
			}
			machine->setPipelineReady(false);
		});
	}

	void randomx_vm_set_dataset(randomx_vm *machine, randomx_dataset *dataset) {
		if (!machine || !dataset || !dataset->memory)
			throw std::invalid_argument("Invalid VM dataset assignment");
		guardedVmCall(machine, nullptr, 0, [&]() {
			machine->setDataset(dataset);
			machine->setPipelineReady(false);
		});
	}

	void randomx_destroy_vm(randomx_vm *machine) {
		assert(machine != nullptr);
		delete machine;
	}

	static void calculateHashSize(randomx_vm *machine, const void *input, size_t inputSize, void *output, size_t outputSize) {
		validateHashArguments(machine, input, inputSize, output, true);
		guardedVmCall(machine, output, outputSize, [&]() {
			machine->setPipelineReady(false);
			alignas(16) uint64_t tempHash[8];
			rxsecure::Guard temp_guard(tempHash, sizeof(tempHash));
			rxargon::hash("RXC/INPUT/v4", input, inputSize, tempHash, sizeof(tempHash));
			machine->checkDma();
			machine->initScratchpad(tempHash);
			machine->checkDma();
			machine->resetRoundingMode();
			for (int chain = 0; chain < RANDOMX_PROGRAM_COUNT - 1; ++chain) {
				machine->run(tempHash);
				machine->checkDma();
				rxargon::hash("RXC/CHAIN/v4", machine->getRegisterFile(), sizeof(randomx::RegisterFile), tempHash, sizeof(tempHash));
				machine->checkDma();
			}
			machine->run(tempHash);
			machine->checkDma();
			machine->getFinalResult(output, outputSize);
		});
	}

	void randomx_calculate_hash(randomx_vm* machine, const void* input, size_t inputSize, void* output) {
		calculateHashSize(machine, input, inputSize, output, RANDOMX_HASH_SIZE);
	}
	void randomx_calculate_mask(randomx_vm* machine, const void* input, size_t inputSize, void* output) {
		calculateHashSize(machine, input, inputSize, output, RANDOMX_MASK_SIZE);
	}
	void randomx_calculate_hash_first(randomx_vm* machine, const void* input, size_t inputSize) {
		validateHashArguments(machine, input, inputSize, nullptr, false);
		guardedVmCall(machine, nullptr, 0, [&]() {
			machine->setPipelineReady(false);
			rxargon::hash("RXC/INPUT/v4", input, inputSize, machine->tempHash, sizeof(machine->tempHash));
			machine->checkDma();
			machine->initScratchpad(machine->tempHash);
			machine->setPipelineReady(true);
		});
	}

	void randomx_calculate_hash_next(randomx_vm* machine, const void* nextInput, size_t nextInputSize, void* output) {
		validateHashArguments(machine, nextInput, nextInputSize, output, true);
		guardedVmCall(machine, output, RANDOMX_HASH_SIZE, [&]() {
			if (!machine->isPipelineReady()) throw std::logic_error("Hash pipeline is not initialized");
			machine->resetRoundingMode();
			for (uint32_t chain = 0; chain < RANDOMX_PROGRAM_COUNT - 1; ++chain) {
				machine->run(machine->tempHash);
				machine->checkDma();
				rxargon::hash("RXC/CHAIN/v4", machine->getRegisterFile(), sizeof(randomx::RegisterFile), machine->tempHash, sizeof(machine->tempHash));
				machine->checkDma();
			}
			machine->run(machine->tempHash);
			machine->checkDma();
			rxargon::hash("RXC/INPUT/v4", nextInput, nextInputSize, machine->tempHash, sizeof(machine->tempHash));
			machine->checkDma();
			machine->hashAndFill(output, RANDOMX_HASH_SIZE, machine->tempHash);
		});
	}

	void randomx_calculate_hash_last(randomx_vm* machine, void* output) {
		validateHashArguments(machine, nullptr, 0, output, true);
		guardedVmCall(machine, output, RANDOMX_HASH_SIZE, [&]() {
			if (!machine->isPipelineReady()) throw std::logic_error("Hash pipeline is not initialized");
			machine->resetRoundingMode();
			for (int chain = 0; chain < RANDOMX_PROGRAM_COUNT - 1; ++chain) {
				machine->run(machine->tempHash);
				machine->checkDma();
				rxargon::hash("RXC/CHAIN/v4", machine->getRegisterFile(), sizeof(randomx::RegisterFile), machine->tempHash, sizeof(machine->tempHash));
				machine->checkDma();
			}
			machine->run(machine->tempHash);
			machine->checkDma();
			machine->getFinalResult(output, RANDOMX_HASH_SIZE);
			machine->setPipelineReady(false);
			rx_secure_wipe(machine->tempHash, sizeof(machine->tempHash));
		});
	}

	void randomx_calculate_commitment(const void* input, size_t inputSize, const void* hash_in, void* com_out) {
		assert(inputSize == 0 || input != nullptr);
		assert(hash_in != nullptr);
		assert(com_out != nullptr);
        rxsecure::Bytes bytes;
        if(inputSize)bytes.insert(bytes.end(),static_cast<const uint8_t*>(input),static_cast<const uint8_t*>(input)+inputSize);
        bytes.insert(bytes.end(),static_cast<const uint8_t*>(hash_in),static_cast<const uint8_t*>(hash_in)+RANDOMX_HASH_SIZE);
        rxargon::hash("RXC/COMMIT/v4",bytes.data(),bytes.size(),com_out,RANDOMX_HASH_SIZE);
	}
}
