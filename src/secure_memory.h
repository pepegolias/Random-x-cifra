/* Mandatory local memory protection. BSD-3-Clause, 2026. */
#ifndef RX_SECURE_MEMORY_H
#define RX_SECURE_MEMORY_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Process-wide, permanent policy. Call before loading secrets/starting threads. */
int rx_security_init(void);
/* Linux NNP is per thread. Set and verify on every calling thread, including
 * callers arriving after the process-wide memory policy was initialized. */
int rx_security_require_no_new_privs(void);
int rx_security_disable_dumps(void);
const char* rx_security_error(void);
/* After rx_security_init: fixed diagnostic status for global sysfs THP policy
 * (always/madvise/never/unavailable/unrecognized/not-inspected). Mandatory
 * process/mapping controls do not depend on this diagnostic. */
const char* rx_security_thp_policy(void);
void* rx_secure_alloc(size_t size);
/* CPU-only Linux secret memory: direct-map removal and GUP refusal, NOT an
 * attestation of exclusion from every DMA/IOMMU domain. No ordinary fallback.
 * Never pass this pointer to a system call as an input or output buffer.
 * Mapping is locked by the kernel, not inherited across fork, freed normally. */
void* rx_secure_alloc_secret(size_t size);
/* R3: never fall back to CPU-only memory. Exact page-multiple extent. */
void* rx_dma_reservation_acquire(size_t bytes);
void rx_dma_reservation_release(void* memory, size_t bytes);
void rx_secure_free(void* memory);
int rx_secure_protect(void* memory, size_t size);
int rx_require_unmergeable(void* memory,size_t bytes);
void rx_secure_random(void* memory, size_t size);
/* Always randomize the full region, then zero it; RNG failure zeros then exits. */
void rx_secure_wipe(void* memory, size_t size);
void rx_security_fatal(const char* message);

#ifdef __cplusplus
}
#endif
#endif
