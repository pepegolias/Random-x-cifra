// Argon2id v1.3 shared by the modified RandomX core and Cifra. BSD-3-Clause.
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include "argon2_core.h"
extern "C" int rx_argon2id_masked_enabled(void);
namespace rxsecure { class Split; }
namespace rxargon {
constexpr uint32_t MEMORY_KIB=1048576, PASSES=4, LANES=4;
static_assert(MEMORY_KIB>=65536 && PASSES>=4 && LANES>=1,"Argon2id below security floor");
class BoundContext {
public:
    const rxsecure::Split& pepper;
    const uint8_t* header;
    size_t header_size;
    const uint32_t lanes,cache_lanes;
    const bool graph,gpu_stream29;
    BoundContext(const rxsecure::Split& p,const uint8_t* h,size_t n,uint32_t main_p=LANES,uint32_t cache_p=LANES,bool graph_profile=false,bool use_gpu_stream29=false);
    ~BoundContext();
    BoundContext(const BoundContext&)=delete;
    BoundContext& operator=(const BoundContext&)=delete;
};
// CLI binds the process-wide lock-free signal flag on its coordinator thread.
class IdleScope {
public:
    using Shield=void(*)(uint8_t*,size_t,void(*)(void*),void*);
private:
    Shield previous_;
public:
    explicit IdleScope(Shield) noexcept;
    ~IdleScope();
    IdleScope(const IdleScope&)=delete;
    IdleScope& operator=(const IdleScope&)=delete;
};
class InterruptionScope {
    const std::atomic<bool>* previous_;
public:
    explicit InterruptionScope(const std::atomic<bool>& flag) noexcept;
    ~InterruptionScope();
    InterruptionScope(const InterruptionScope&)=delete;
    InterruptionScope& operator=(const InterruptionScope&)=delete;
};
const BoundContext* binding();
uint32_t effective_lanes();
void fill_parallel(argon2_instance_t& instance);
void mix_graph_lane(argon2_instance_t&,uint32_t pass,uint32_t lane);
// RFC 9106 H0 including native secret K and associated data X. Also used by
// the RandomX cache (outlen=0), whose memory construction is not a hash API.
void initial_digest(uint8_t* out,const argon2_context& ctx,argon2_type type,
                    const rxsecure::Split* split_secret=nullptr);
void initialize_bound(argon2_instance_t* instance,argon2_context* ctx);
void derive(const uint8_t* key,size_t key_size,const uint8_t* salt,size_t salt_size,
            uint8_t* out,size_t out_size,uint32_t memory=MEMORY_KIB,
            uint32_t passes=PASSES,uint32_t lanes=effective_lanes(),
            const uint8_t* secret=nullptr,size_t secret_size=0,
            const rxsecure::Split* split_secret=nullptr,
            const uint8_t* ad=nullptr,size_t ad_size=0);
// Domain is the Argon2id salt; password is BLAKE2b-512 of the supplied input bytes.
void hash(const char* domain,const void* input,size_t input_size,void* out,size_t out_size);
void keyed_hash(const char* domain,const void* input,size_t input_size,
                const void* key,size_t key_size,void* out,size_t out_size);
void keyed_hash_split(const char* domain,const void* input,size_t input_size,
                const rxsecure::Split& key,void* out,size_t out_size);
}
