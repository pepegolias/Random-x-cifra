#pragma once
#include <cstddef>
#include <cstdint>
namespace cifra { namespace platform {
enum class Status { Admitted, AdvertisedGuest, Inconclusive, ClockAnomaly };
Status classify(bool hypervisor,int generation,const uint64_t* samples,size_t count);
Status inspect();
const char* description(Status) noexcept;
void require_native();
}}
