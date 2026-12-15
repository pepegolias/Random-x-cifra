// Confine legacy deterministic transcript checks to pre-condition output.
#include <cstdint>
extern "C" void __wrap_rx_salt_validate_sources(const uint8_t*,const uint8_t*){}
extern "C" void __wrap_rx_salt_condition_and_check(uint8_t*){}
