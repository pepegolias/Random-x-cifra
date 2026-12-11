#include "memory_pool.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <stdexcept>

namespace {
unsigned checks, wipe_calls;
unsigned char storage[16];
rxargon::detail::PoolLoan loan;
void check(bool ok, const char* name) {
    ++checks;
    if (!ok) throw std::runtime_error(name);
}
}

extern "C" void __wrap_rx_secure_wipe(void* p, std::size_t n) {
    ++wipe_calls;
    check(loan.outstanding(), "loan remains outstanding during wipe");
    check(p == storage && (n == 5 || n == 8), "only the outstanding span is wiped");
    std::memset(p, 0, n);
}

int main() {
    try {
        std::fill(std::begin(storage), std::end(storage), 0xa5);
        check(!loan.borrow(0), "zero-length loan rejected");
        check(!loan.borrow(rxargon::POOL_BYTES + 1), "oversized loan rejected");
        check(!loan.give_back(storage, storage, 8), "return with no outstanding loan rejected");
        check(loan.borrow(8), "valid loan accepted");
        check(!loan.borrow(1), "second loan refused");
        check(!loan.give_back(storage, storage + 1, 8), "wrong pointer refused");
        check(!loan.give_back(nullptr, nullptr, 8), "null pool refused");
        check(!loan.give_back(storage, storage, 0), "zero-length return refused");
        check(!loan.give_back(storage, storage, 7), "short return refused");
        check(!loan.give_back(storage, storage, 9), "long return refused");
        check(loan.outstanding() && wipe_calls == 0, "bad returns neither release nor write");
        check(loan.give_back(storage, storage, 8), "exact return accepted");
        check(!loan.outstanding() && wipe_calls == 1, "wipe completes before clearing loan");
        check(std::all_of(storage, storage + 8, [](unsigned char v){return v == 0;}),
              "whole used span wiped");
        check(std::all_of(storage + 8, storage + 16, [](unsigned char v){return v == 0xa5;}),
              "adjacent span not modified");
        check(!loan.give_back(storage, storage, 8), "duplicate return refused");
        check(loan.borrow(5) && loan.give_back(storage, storage, 5) && wipe_calls == 2,
              "new size accepted after release");
        std::printf("PASS %u pool loan checks\n", checks);
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "FAIL: %s\n", e.what());
        return 1;
    }
}
