/* Linux LP64 syscall ABI. No libc call or errno access on supported ABIs.
 * Keep this translation unit separate so tests can wrap the raw boundary.
 * BSD-3-Clause, 2026. */
#include "direct_syscall_visibility.h"
#if defined(__linux__) && defined(__LP64__) && defined(__x86_64__)
RX_DIRECT_INTERNAL long rx_direct_syscall6(long number,long a1,long a2,long a3,long a4,long a5,long a6) {
    long result;
    register long r10 __asm__("r10")=a4;
    register long r8 __asm__("r8")=a5;
    register long r9 __asm__("r9")=a6;
    __asm__ __volatile__("syscall"
        : "=a"(result)
        : "a"(number),"D"(a1),"S"(a2),"d"(a3),"r"(r10),"r"(r8),"r"(r9)
        : "rcx","r11","memory","cc");
    return result;
}
#elif defined(__linux__) && defined(__LP64__) && defined(__aarch64__)
RX_DIRECT_INTERNAL long rx_direct_syscall6(long number,long a1,long a2,long a3,long a4,long a5,long a6) {
    register long x0 __asm__("x0")=a1;
    register long x1 __asm__("x1")=a2;
    register long x2 __asm__("x2")=a3;
    register long x3 __asm__("x3")=a4;
    register long x4 __asm__("x4")=a5;
    register long x5 __asm__("x5")=a6;
    register long x8 __asm__("x8")=number;
    __asm__ __volatile__("svc #0"
        : "+r"(x0)
        : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x8)
        : "memory","cc");
    return x0;
}
#else
#include <errno.h>
RX_DIRECT_INTERNAL long rx_direct_syscall6(long number,long a1,long a2,long a3,long a4,long a5,long a6) {
    (void)number;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;(void)a6;
    return -ENOSYS;
}
#endif
