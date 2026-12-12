#pragma once
#include <atomic>
#include <thread>
#include <sys/types.h>

namespace cifra { namespace power {
class Guard {
    std::atomic<bool>& cancel_;
    std::atomic<bool> leaving_{false};
    int socket_=-1;
    pid_t child_=-1;
    std::thread monitor_;
    void close() noexcept;
public:
    explicit Guard(std::atomic<bool>& cancel);
    ~Guard();
    Guard(const Guard&)=delete;
    Guard& operator=(const Guard&)=delete;
};
}}
