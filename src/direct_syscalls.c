/* Typed Linux wrappers; test injection exists only through linker --wrap.
 * BSD-3-Clause, 2026. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "direct_syscalls.h"
#include <errno.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <unistd.h>
#if RX_DIRECT_SYSCALL_ABI
typedef char rx_syscall_long_is_64[(sizeof(long)==8 && sizeof(void*)==8)?1:-1];
typedef char rx_syscall_off_t_is_64[(sizeof(off_t)==sizeof(long))?1:-1];
typedef char rx_syscall_time_layout[(sizeof(time_t)==sizeof(long) &&
                                   sizeof(struct timespec)==2*sizeof(long))?1:-1];
static long checked_result(long result) {
    /* Linux reserves exactly -4095..-1 for errno. Preserve every other bit,
     * and preserve errno on success, including wide ssize_t/pointer results. */
    if((unsigned long)result >= (unsigned long)-4095L) {
        errno=(int)-result;
        return -1;
    }
    return result;
}
#endif
int rx_direct_syscall_backend(void) { return RX_DIRECT_SYSCALL_ABI; }
int rx_direct_memfd_secret(unsigned flags) {
#if !defined(SYS_memfd_secret)
    (void)flags;
    errno=ENOSYS;
    return -1;
#elif RX_DIRECT_SYSCALL_ABI
    return (int)checked_result(rx_direct_syscall6(SYS_memfd_secret,(long)flags,0,0,0,0,0));
#else
    return (int)syscall(SYS_memfd_secret,flags);
#endif
}
int rx_direct_ftruncate(int fd,off_t length) {
#if RX_DIRECT_SYSCALL_ABI
    return (int)checked_result(rx_direct_syscall6(SYS_ftruncate,(long)fd,(long)length,0,0,0,0));
#else
    return ftruncate(fd,length);
#endif
}
int rx_direct_close(int fd) {
#if RX_DIRECT_SYSCALL_ABI
    return (int)checked_result(rx_direct_syscall6(SYS_close,(long)fd,0,0,0,0,0));
#else
    return close(fd);
#endif
}
ssize_t rx_direct_process_vm_readv(pid_t pid,const struct iovec* local,
    unsigned long local_count,const struct iovec* remote,
    unsigned long remote_count,unsigned long flags) {
#if !defined(SYS_process_vm_readv)
    (void)pid; (void)local; (void)local_count;
    (void)remote; (void)remote_count; (void)flags;
    errno=ENOSYS;
    return -1;
#elif RX_DIRECT_SYSCALL_ABI
    return (ssize_t)checked_result(rx_direct_syscall6(SYS_process_vm_readv,
        (long)pid,(long)(uintptr_t)local,(long)local_count,
        (long)(uintptr_t)remote,(long)remote_count,(long)flags));
#else
    return (ssize_t)syscall(SYS_process_vm_readv,pid,local,local_count,
        remote,remote_count,flags);
#endif
}
ssize_t rx_direct_getrandom(void* buffer,size_t size,unsigned flags) {
#if RX_DIRECT_SYSCALL_ABI
    return (ssize_t)checked_result(rx_direct_syscall6(SYS_getrandom,
        (long)(uintptr_t)buffer,(long)size,(long)flags,0,0,0));
#else
    return getrandom(buffer,size,flags);
#endif
}
void* rx_direct_mmap(void* address,size_t size,int protection,int flags,int fd,off_t offset) {
#if RX_DIRECT_SYSCALL_ABI
    long result=checked_result(rx_direct_syscall6(SYS_mmap,(long)(uintptr_t)address,
        (long)size,(long)protection,(long)flags,(long)fd,(long)offset));
    return result==-1 ? MAP_FAILED : (void*)(uintptr_t)result;
#else
    return mmap(address,size,protection,flags,fd,offset);
#endif
}
int rx_direct_munmap(void* address,size_t size) {
#if RX_DIRECT_SYSCALL_ABI
    return (int)checked_result(rx_direct_syscall6(SYS_munmap,(long)(uintptr_t)address,(long)size,0,0,0,0));
#else
    return munmap(address,size);
#endif
}
int rx_direct_mprotect(void* address,size_t size,int protection) {
#if RX_DIRECT_SYSCALL_ABI
    return (int)checked_result(rx_direct_syscall6(SYS_mprotect,(long)(uintptr_t)address,(long)size,(long)protection,0,0,0));
#else
    return mprotect(address,size,protection);
#endif
}
int rx_direct_madvise(void* address,size_t size,int advice) {
#if RX_DIRECT_SYSCALL_ABI
    return (int)checked_result(rx_direct_syscall6(SYS_madvise,(long)(uintptr_t)address,(long)size,(long)advice,0,0,0));
#else
    return madvise(address,size,advice);
#endif
}
int rx_direct_mlock(const void* address,size_t size) {
#if RX_DIRECT_SYSCALL_ABI
    return (int)checked_result(rx_direct_syscall6(SYS_mlock,(long)(uintptr_t)address,(long)size,0,0,0,0));
#else
    return mlock(address,size);
#endif
}
int rx_direct_mlockall(int flags) {
#if RX_DIRECT_SYSCALL_ABI
    return (int)checked_result(rx_direct_syscall6(SYS_mlockall,(long)flags,0,0,0,0,0));
#else
    return mlockall(flags);
#endif
}
int rx_direct_clock_gettime(clockid_t clock,struct timespec* value) {
#if RX_DIRECT_SYSCALL_ABI
    return (int)checked_result(rx_direct_syscall6(SYS_clock_gettime,(long)clock,(long)(uintptr_t)value,0,0,0,0));
#else
    return clock_gettime(clock,value);
#endif
}
