#pragma once
#include <cstddef>
namespace cifra { namespace crypto {
void require();
void* allocate(size_t) noexcept;
void release(void*) noexcept;
void* resize(void*,size_t) noexcept;
void* zero_allocate(size_t,size_t) noexcept;
char* duplicate(const char*) noexcept;
} }
