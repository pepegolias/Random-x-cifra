/* Internal implementation symbols must bind locally in ELF shared links. */
#ifndef RX_DIRECT_SYSCALL_VISIBILITY_H
#define RX_DIRECT_SYSCALL_VISIBILITY_H
#if defined(__ELF__) && (defined(__GNUC__) || defined(__clang__))
#define RX_DIRECT_INTERNAL __attribute__((visibility("hidden")))
#else
#define RX_DIRECT_INTERNAL
#endif
#endif
