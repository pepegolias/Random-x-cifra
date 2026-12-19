#pragma once
#include <array>
#include <atomic>
#include <thread>
#include <sys/types.h>

namespace cifra { namespace power {
void request_cleanup(pid_t target);
class Guard {
    std::atomic<bool>& cancel_;
    std::atomic<bool> leaving_{false};
    int socket_=-1, listener_=-1, requester_=-1;
    std::array<unsigned char,32> session_{};
    pid_t child_=-1;
    std::thread monitor_;
    void close(bool cleaned=false) noexcept;
public:
    explicit Guard(std::atomic<bool>& cancel);
    ~Guard();
    void finish_after_cleanup() noexcept { close(true); }
    Guard(const Guard&)=delete;
    Guard& operator=(const Guard&)=delete;
};
}}
