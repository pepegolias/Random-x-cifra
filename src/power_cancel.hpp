#pragma once
#include <atomic>
#include <stdexcept>
namespace cifra { namespace power {
inline std::atomic<bool>& cancelled() noexcept {
    static std::atomic<bool> flag{false};
    return flag;
}
inline void check() {
    if(cancelled().load(std::memory_order_acquire))
        throw std::runtime_error("Operacao revogada pela protecao de energia");
}
}}
