/* Linker-only CLI denial fixture reconstructed from the retained contract.
 * Link with --wrap=prctl. Any later prctl option exits 93, so bypassing the
 * mandatory initial SET cannot silently continue through initialization. */
#define _GNU_SOURCE 1
#include <errno.h>
#include <stdarg.h>
#include <sys/prctl.h>
#include <unistd.h>
int __wrap_prctl(int option, ...) {
    if (option != PR_SET_NO_NEW_PRIVS) _exit(93);
    va_list args;
    unsigned long a, b, c, d;
    va_start(args, option);
    a = va_arg(args, unsigned long); b = va_arg(args, unsigned long);
    c = va_arg(args, unsigned long); d = va_arg(args, unsigned long);
    va_end(args);
    if (a != 1UL || b || c || d) _exit(94);
    errno = EPERM;
    return -1;
}
