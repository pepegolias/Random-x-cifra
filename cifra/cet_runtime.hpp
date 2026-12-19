#pragma once
#include <cstddef>
#include <signal.h>

namespace cifra { namespace cet {
bool shadow_stack_active() noexcept;
void require_locked_shadow_stack();
class SignalStack {
    void* mapping_=nullptr;
    size_t page_=0,bytes_=0;
    stack_t previous_{};
public:
    SignalStack();
    ~SignalStack();
    SignalStack(const SignalStack&)=delete;
    SignalStack& operator=(const SignalStack&)=delete;
};
void install_cancellation(void (*handler)(int));
}}
