#pragma once
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>

namespace rxplatform { class DmaWatch; }

namespace rxargon {
constexpr size_t POOL_BYTES = size_t(1048576)*1024;
constexpr size_t POOL_RESERVATION_BYTES = POOL_BYTES+3*4096;
constexpr size_t OPERATION_BUDGET = size_t(2)*1024*1024*1024;
namespace detail {
// One outstanding loan. Only the recorded span may be returned and erased.
class PoolLoan {
    size_t bytes_ = 0;
public:
    bool outstanding() const noexcept { return bytes_ != 0; }
    bool borrow(size_t bytes) noexcept;
    bool give_back(void* pool, void* returned, size_t bytes,size_t trailing=0) noexcept;
};
}
// One pinned Argon2 matrix per admitted operation. The process queue and a
// per-UID flock cover the entire operation, including its RandomX caches.
class Operation {
    std::unique_ptr<rxplatform::DmaWatch> monitor_;
    std::mutex monitor_mutex_;
    void* reservation_ = nullptr;
    void* pool_ = nullptr;
    int lock_ = -1;
    bool owner_ = false;
    bool ecc_ = false;
    detail::PoolLoan loan_;
public:
    Operation();
    ~Operation();
    Operation(const Operation&) = delete;
    Operation& operator=(const Operation&) = delete;
    void* borrow(size_t bytes);
    void give_back(void* p,size_t bytes,size_t trailing=0) noexcept;
    static Operation* current();
    // Thread-safe checkpoint on the captured owner; worker TLS is deliberately
    // not used to locate the operation. The owner outlives all joined workers.
    void check_dma();
    void check_dram_guards() const;
    bool ecc_reported() const noexcept{return ecc_;}
    static void check_current_dma();
};
class Matrix {
    Operation scope_;
    void* base_=nullptr;
    void* p_=nullptr;
    size_t n_,offset_=0;
public:
    explicit Matrix(size_t n);
    ~Matrix();
    void* data() const { return p_; }
};
// Exposed to focused admission tests; no configurable production limits.
bool within_budget(uint64_t physical,uint64_t available,uint64_t cap,
                   uint64_t current,uint64_t memlock);
}
