/* Regression fixture only: no kernel socket, lock file or secure pool is used.
 * A failed flock must retain its errno across a successful monitor drain. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "memory_pool.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
const int monitor_fd=19001, pool_lock_fd=19002;
int flock_error;
unsigned socket_calls, open_calls, flock_calls, recv_calls, random_calls;
unsigned allocations, security_inits, frees, wipes, monitor_closes, lock_closes, unexpected_closes;
unsigned checks, failures;
void expect(bool condition,const char* label) {
    ++checks;
    if(!condition) {++failures;std::fprintf(stderr,"FAIL errno=%d: %s\n",flock_error,label);}
}
void reset(int error) {
    flock_error=error;
    socket_calls=open_calls=flock_calls=recv_calls=random_calls=0;
    allocations=security_inits=frees=wipes=monitor_closes=lock_closes=unexpected_closes=0;
}
}

extern "C" int __wrap_rx_dma_preflight(void) { return 0; }
extern "C" const char* __wrap_rx_dma_error_message(int) { return "fixture preflight failure"; }
extern "C" int __wrap_socket(int,int,int) { ++socket_calls;return monitor_fd; }
extern "C" int __wrap_setsockopt(int fd,int,int,const void*,socklen_t) {
    if(fd!=monitor_fd)std::abort();
    return 0;
}
extern "C" int __wrap_bind(int fd,const sockaddr*,socklen_t) {
    if(fd!=monitor_fd)std::abort();
    return 0;
}
extern "C" ssize_t __wrap_recvmsg(int fd,msghdr*,int flags) {
    if(fd!=monitor_fd || flags!=MSG_DONTWAIT)std::abort();
    ++recv_calls;errno=EAGAIN;return -1;
}
extern "C" int __wrap_open(const char* path,int flags,...) {
    const std::string wanted="/tmp/rxc11-pool-"+std::to_string(getuid())+".lock";
    if(path!=wanted || !(flags&O_NOFOLLOW) || !(flags&O_CLOEXEC))std::abort();
    ++open_calls;return pool_lock_fd;
}
extern "C" int __wrap_fstat(int fd,struct stat* info) {
    if(fd!=pool_lock_fd)std::abort();
    std::memset(info,0,sizeof(*info));
    info->st_mode=S_IFREG|0600;info->st_uid=getuid();info->st_nlink=1;
    return 0;
}
extern "C" int __wrap_flock(int fd,int operation) {
    if(fd!=pool_lock_fd || operation!=(LOCK_EX|LOCK_NB))std::abort();
    ++flock_calls;errno=flock_error;return -1;
}
extern "C" int __wrap_close(int fd) {
    if(fd==monitor_fd)++monitor_closes;
    else if(fd==pool_lock_fd)++lock_closes;
    else {++unexpected_closes;errno=EBADF;return -1;}
    return 0;
}
extern "C" void* __wrap_rx_secure_alloc(std::size_t) {
    ++allocations;throw std::runtime_error("fixture reached forbidden secure allocation");
}
extern "C" int __wrap_rx_security_init(void) {
    ++security_inits;throw std::runtime_error("fixture reached forbidden secure initialization");
}
extern "C" const char* __wrap_rx_security_error(void) { return "fixture secure initialization failure"; }
extern "C" void __wrap_rx_secure_free(void*) { ++frees; }
extern "C" void __wrap_rx_secure_wipe(void*,std::size_t) { ++wipes; }
extern "C" void __wrap_rx_secure_random(void*,std::size_t) {
    ++random_calls;
    /* Stops the buggy retry path before sleeping or consulting real resources. */
    throw std::runtime_error("fixture reached retry after permanent flock error");
}
extern "C" [[noreturn]] void __wrap_rx_security_fatal(const char*) { std::abort(); }

int main() {
    const int errors[]={EBADF,ENOLCK};
    for(int error:errors) {
        reset(error);
        std::string diagnostic;
        try {rxargon::Operation operation;diagnostic="unexpected constructor success";}
        catch(const std::exception& failure) {diagnostic=failure.what();}
        expect(diagnostic=="Falha no lock do pool","original flock error is rejected immediately");
        expect(socket_calls==1 && open_calls==1,"fixture reached subscribed monitor and synthetic lock");
        expect(flock_calls==1,"permanent flock error is not retried");
        expect(recv_calls>=1,"monitor performed a drain returning EAGAIN");
        expect(random_calls==0,"pause/retry path was never entered");
        expect(allocations==0 && security_inits==0,"secure initialization and pool allocation were never entered");
        expect(frees==0 && wipes==0,"no unallocated secure memory was freed or wiped");
        expect(monitor_closes==1 && lock_closes==1 && unexpected_closes==0,
               "both synthetic descriptors close exactly once");
        expect(rxargon::Operation::current()==nullptr,"failed admission never becomes active");
        std::printf("CASE errno=%d diagnostic=%s alloc=%u retry=%u closes=%u/%u\n",
                    error,diagnostic.c_str(),allocations,random_calls,monitor_closes,lock_closes);
    }
    std::printf("RESULT checks=%u failures=%u; synthetic flock/monitor boundary only\n",checks,failures);
    return failures?1:0;
}

// CPU-only pool entry point shares this fixture's synthetic allocator.
extern "C" void* __wrap_rx_secure_alloc_secret(size_t n) { return __wrap_rx_secure_alloc(n); }

extern "C" void* __wrap_rx_dma_reservation_acquire(size_t n) {
    return __wrap_rx_secure_alloc(n);
}
extern "C" void __wrap_rx_dma_reservation_release(void* p, size_t) {
    __wrap_rx_secure_free(p);
}
