#pragma once
#include <array>
#include <cstdint>
#include <vector>
namespace rxsecure { class Split; }
namespace cifra { namespace tpm {
using Packet=std::vector<uint8_t>;
struct Config { uint32_t index; std::array<uint8_t,34> name; };
// Public provisioning metadata only. No secret is accepted in the environment.
Config parse_config(const char* index,const char* name);
class Transport {
public:
    virtual ~Transport() {}
    virtual Packet exchange(const Packet&)=0;
};
// Protocol seam for tests; the production entry point always uses the local TPM.
uint64_t increment_checked(Transport&,const Config&);
struct Counter { std::array<uint8_t,34> name; uint64_t value; };
Counter next_hardware_counter();
void enroll_counter_state();
Counter reserve_counter(Transport&,const Config&,const char* path);
void initialize_counter_state(Transport&,const Config&,const char* path);
Counter next_protected_counter(const rxsecure::Split&);
void enroll_protected_counter(const rxsecure::Split&,const char* previous);
Counter reserve_protected_counter(Transport&,const Config&,const char*,const rxsecure::Split&);
void initialize_protected_counter(Transport&,const Config&,const char*,const rxsecure::Split&,const char* previous=nullptr);
}}
