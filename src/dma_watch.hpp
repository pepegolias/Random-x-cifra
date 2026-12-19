/* Reconstructed cooperative DMA-event admission monitor. BSD-3-Clause. */
#ifndef RX_DMA_WATCH_HPP
#define RX_DMA_WATCH_HPP
#include <cstddef>

namespace rxplatform {
enum class DmaEvent { irrelevant, relevant, invalid };
DmaEvent classify_dma_uevent(const char* data, std::size_t size) noexcept;
enum class DmaWatchFailure {
    none, setup, receive, authentication, invalid_event, relevant_event, drain_limit,
    policy_revoked
};
const char* dma_watch_failure_message(DmaWatchFailure failure) noexcept;

/* Caller must serialize all access. Each check drains events, revalidates the
 * IOMMU/Thunderbolt policy, then drains events that arrived during that scan.
 * This is cooperative observation, not continuous physical DMA exclusion. */
class DmaWatch {
public:
    DmaWatch();
    ~DmaWatch() noexcept;
    void check();
    DmaWatchFailure failure() const noexcept { return failure_; }
    DmaWatch(const DmaWatch&) = delete;
    DmaWatch& operator=(const DmaWatch&) = delete;
private:
    [[noreturn]] void fail(DmaWatchFailure failure);
    void drain();
    int fd_;
    DmaWatchFailure failure_;
};
}
#endif
