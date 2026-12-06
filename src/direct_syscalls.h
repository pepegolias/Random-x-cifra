/* Critical Linux system-call boundary. BSD-3-Clause, 2026. */
#ifndef RX_DIRECT_SYSCALLS_H
#define RX_DIRECT_SYSCALLS_H
#include "direct_syscall_visibility.h"
#include <stddef.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#if defined(__linux__) && defined(__LP64__) && \
    (defined(__x86_64__) || defined(__aarch64__))
#define RX_DIRECT_SYSCALL_ABI 1
#else
#define RX_DIRECT_SYSCALL_ABI 0
#endif
#ifdef __cplusplus
extern "C" {
#endif
/* Raw Linux result, without errno translation. Unsupported ABIs return
 * -ENOSYS; typed functions below explicitly use libc on those ABIs. */
RX_DIRECT_INTERNAL long rx_direct_syscall6(long number,long a1,long a2,long a3,long a4,long a5,long a6);
/* 1: Linux x86_64/AArch64 LP64 inline assembly; 0: explicit libc fallback.
 * This does not bypass kernel policy, seccomp, ptrace, or a hostile host. */
RX_DIRECT_INTERNAL int rx_direct_syscall_backend(void);
RX_DIRECT_INTERNAL ssize_t rx_direct_getrandom(void* buffer,size_t size,unsigned flags);
RX_DIRECT_INTERNAL void* rx_direct_mmap(void* address,size_t size,int protection,int flags,int fd,off_t offset);
RX_DIRECT_INTERNAL int rx_direct_munmap(void* address,size_t size);
RX_DIRECT_INTERNAL int rx_direct_mprotect(void* address,size_t size,int protection);
RX_DIRECT_INTERNAL int rx_direct_madvise(void* address,size_t size,int advice);
RX_DIRECT_INTERNAL int rx_direct_mlock(const void* address,size_t size);
RX_DIRECT_INTERNAL int rx_direct_mlockall(int flags);
RX_DIRECT_INTERNAL int rx_direct_clock_gettime(clockid_t clock,struct timespec* value);
RX_DIRECT_INTERNAL int rx_direct_memfd_secret(unsigned flags);
RX_DIRECT_INTERNAL int rx_direct_ftruncate(int fd,off_t length);
RX_DIRECT_INTERNAL int rx_direct_close(int fd);
RX_DIRECT_INTERNAL ssize_t rx_direct_process_vm_readv(pid_t pid,
    const struct iovec* local,unsigned long local_count,
    const struct iovec* remote,unsigned long remote_count,unsigned long flags);
#ifdef __cplusplus
}
#endif
#endif
