#include "memory_pool.hpp"
#include "platform_dma.hpp"
#include "dataset.hpp"
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
static unsigned calls, allocations, leases;
static int refusal;
extern "C" int __wrap_rx_dma_preflight(void){++calls;return refusal;}
extern "C" void* __wrap_rx_secure_alloc(std::size_t){++allocations;std::abort();}
extern "C" void* __wrap_rx_dma_reservation_acquire(size_t) {
    ++leases;
    return nullptr; // This fixture has no approved provider.
}
int main(){
    unsigned checks=0;
    for(int status:{rxplatform::iommu_empty,rxplatform::thunderbolt_insecure}){
        refusal=status;calls=allocations=0;bool rejected=false;
        try{rxargon::Operation operation;}
        catch(const std::runtime_error&){rejected=true;}
        if(!rejected||calls!=1||allocations||leases||rxargon::Operation::current()){
            std::fprintf(stderr,"FAIL: refused DMA preflight did not stop pool admission\n");return 1;
        }
        ++checks;
        calls=0;
        if(randomx_alloc_cache(RANDOMX_FLAG_DEFAULT) || calls!=1 || allocations || leases)
            return 2;
        ++checks;
        randomx_cache cache{};
        cache.initialize = randomx::initCache;
        for (bool public_api : {false, true}) {
            calls = allocations = 0; rejected = false;
            try {
                if (public_api) randomx_init_cache(&cache, "synthetic", 9);
                else randomx::initCache(&cache, "synthetic", 9);
            } catch (const std::invalid_argument&) {
                // Public API validates allocated storage before DMA admission.
                // A null-storage cache must fail there without any allocation.
                rejected = public_api;
            } catch (const std::runtime_error&) { rejected = !public_api; }
            if (!rejected || calls != (public_api ? 0U : 1U) || allocations || cache.memory) {
                std::fprintf(stderr, "FAIL: cache API processed data before DMA refusal\n");
                return 1;
            }
            ++checks;
        }
    }
    refusal=calls=allocations=leases=0;
    if(randomx_alloc_cache(RANDOMX_FLAG_DEFAULT) || calls!=1 || allocations || leases!=1)
        return 3;
    ++checks;
    std::printf("PASS %u integration cases: pool/direct cache DMA refusal and public cache invalid-storage refusal precede processing/allocation\n",checks);
    return 0;
}

// CPU-only pool entry point shares this fixture's synthetic allocator.
extern "C" void* __wrap_rx_secure_alloc_secret(size_t n) { return __wrap_rx_secure_alloc(n); }
