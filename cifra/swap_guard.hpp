#pragma once
#include <string>
#include <cstddef>
#include <cstdint>
namespace cifra { namespace swapguard {
bool no_active_swap(const std::string&);
bool strict_zero(const std::string&);
void require_no_swap();
void protect_idle(uint8_t*,size_t,void(*while_sealed)(void*),void*);
void protect_cli_idle(uint8_t*,size_t,void(*while_sealed)(void*),void*);
}}
