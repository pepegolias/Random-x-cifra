#include "dataset.hpp"
#include "jit_compiler.hpp"
#include "dma_watch.hpp"
#include "memory_pool.hpp"
#include <limits>
#include <stdexcept>

namespace randomx {

void initCacheCompile(randomx_cache* cache, const void* key, size_t keySize) {
    if (!cache || !cache->memory || !cache->jit || cache->jitInvalidated || (keySize && !key) ||
        keySize > std::numeric_limits<uint32_t>::max())
        throw std::invalid_argument("Invalid JIT cache initialization arguments");
    try {
        // Keep observation alive through all compiler phases. The cache fill
        // retains its own platform admission and worker cleanup contracts.
        std::unique_ptr<rxplatform::DmaWatch> local_monitor;
        if (!rxargon::Operation::current())
            local_monitor.reset(new rxplatform::DmaWatch());
        const auto check_dma = [&]() {
            if (local_monitor) local_monitor->check();
            else rxargon::Operation::check_current_dma();
        };
        check_dma();
        initCache(cache, key, keySize);
        check_dma();
        cache->jit->enableWriting();
        check_dma();
        cache->jit->generateSuperscalarHash(cache->programs, cache->reciprocalCache);
        check_dma();
        cache->jit->generateDatasetInitCode();
        check_dma();
        cache->jit->enableExecution();
        check_dma();
    } catch (...) {
        // Revoke generated executable storage as well as erasing data.
        // This JIT cache is terminally invalid and must be replaced.
        invalidateCache(cache);
        throw;
    }
}

} // namespace randomx
