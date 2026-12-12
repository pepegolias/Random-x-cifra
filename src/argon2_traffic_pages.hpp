#pragma once
#include <array>
#include <cstdint>
namespace rxargon {
class TrafficPages {
    void* arena_=nullptr;
    std::array<uint64_t*,128> pages_{};
public:
    TrafficPages()=default;
    ~TrafficPages();
    TrafficPages(const TrafficPages&)=delete;
    TrafficPages& operator=(const TrafficPages&)=delete;
    void refresh(unsigned lanes);
    uint64_t* const* data() const noexcept{return pages_.data();}
};
}
