#pragma once
#include "cifra.hpp"
namespace cifra { namespace salt_health {
bool distribution(const Salt&) noexcept;
bool correlated(const Salt&,const Salt&) noexcept;
class Monitor {
    Salt previous_{};
    bool have_=false,locked_=false;
public:
    void ensure_unlocked() const;
    void reject();
    void accept(const Salt&);
};
}}
extern "C" void rx_salt_validate_sources(const uint8_t os[64],const uint8_t silicon[32]);
extern "C" void rx_salt_condition_and_check(uint8_t salt[1280]);
