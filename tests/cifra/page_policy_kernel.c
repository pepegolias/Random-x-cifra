/* Real-kernel page-policy smoke test. Public synthetic data only; no wrappers,
 * production-cost changes, key provisioning, or resource-limit increases. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "secure_memory.h"
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

enum { PAGE_BYTES = 4096, PAYLOAD_BYTES = 3 * PAGE_BYTES + 17,
       PAYLOAD_PAGES = 4 };
static unsigned checks;

static int check(int ok, const char* description) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", description);
        return 0;
    }
    ++checks;
    printf("PASS: %s\n", description);
    return 1;
}

struct mapping {
    int found, covers_payload, no_huge, locked, dont_dump;
    unsigned long kernel_kib, mmu_kib, anonymous_huge_kib;
    int have_kernel, have_mmu, have_anonymous_huge;
};

static int flag_present(const char* flags, const char* wanted) {
    const size_t n = strlen(wanted);
    while (*flags) {
        while (isspace((unsigned char)*flags)) ++flags;
        const char* first = flags;
        while (*flags && !isspace((unsigned char)*flags)) ++flags;
        if ((size_t)(flags - first) == n && memcmp(first, wanted, n) == 0)
            return 1;
    }
    return 0;
}

static int observe_mapping(const void* pointer, size_t length,
                           struct mapping* result) {
    FILE* smaps = fopen("/proc/self/smaps", "re");
    if (!smaps) return -1;
    const uintptr_t address = (uintptr_t)pointer;
    char line[2048];
    int active = 0;
    memset(result, 0, sizeof(*result));
    while (fgets(line, sizeof(line), smaps)) {
        unsigned long first, last, value;
        if (sscanf(line, "%lx-%lx", &first, &last) == 2) {
            if (active) break;
            active = address >= first && address < last;
            if (active) {
                result->found = 1;
                result->covers_payload = length <= last - address;
            }
            continue;
        }
        if (!active) continue;
        if (sscanf(line, "KernelPageSize: %lu kB", &value) == 1) {
            result->have_kernel = 1;
            result->kernel_kib = value;
        } else if (sscanf(line, "MMUPageSize: %lu kB", &value) == 1) {
            result->have_mmu = 1;
            result->mmu_kib = value;
        } else if (sscanf(line, "AnonHugePages: %lu kB", &value) == 1) {
            result->have_anonymous_huge = 1;
            result->anonymous_huge_kib = value;
        } else if (strncmp(line, "VmFlags:", 8) == 0) {
            result->no_huge = flag_present(line + 8, "nh");
            result->locked = flag_present(line + 8, "lo");
            result->dont_dump = flag_present(line + 8, "dd");
        }
    }
    const int failed = ferror(smaps);
    const int close_failed = fclose(smaps);
    return failed || close_failed ? -1 : 0;
}

#define REQUIRE(condition, description) \
    do { if (!check((condition), (description))) goto cleanup; } while (0)

int main(void) {
    struct rlimit before, after;
    unsigned char* payload = NULL;
    unsigned char* readonly = MAP_FAILED;
    int result = 1;
    if (getrlimit(RLIMIT_MEMLOCK, &before)) {
        fprintf(stderr, "BLOCKED: cannot inspect MEMLOCK: %s\n", strerror(errno));
        return 77;
    }
    if (rx_security_init()) {
        fprintf(stderr, "BLOCKED: real memory-policy initialization: %s\n",
                rx_security_error());
        return 77;
    }
    REQUIRE(sysconf(_SC_PAGESIZE) == PAGE_BYTES, "real base page size is 4096 bytes");
    REQUIRE(prctl(PR_GET_THP_DISABLE, 0UL, 0UL, 0UL, 0UL) == 1,
            "process THP disable is active");
    REQUIRE(prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 0,
            "process core dumps remain disabled");

    payload = rx_secure_alloc(PAYLOAD_BYTES);
    REQUIRE(payload != NULL, "allocate a small protected mapping without changing limits");
    REQUIRE((uintptr_t)payload % PAGE_BYTES == 0, "payload starts on a 4096-byte boundary");
    /* Observe residency before reading payload bytes, so this test does not
     * itself bring missing payload pages into memory before the observation. */
    unsigned char residency[PAYLOAD_PAGES] = {0};
    REQUIRE(mincore(payload, PAYLOAD_PAGES * PAGE_BYTES, residency) == 0,
            "mincore observes every payload page before test reads");
    int resident = 1;
    for (size_t i = 0; i < PAYLOAD_PAGES; ++i) resident &= (residency[i] & 1) != 0;
    REQUIRE(resident, "every newly allocated payload page is already resident");
    int zero = 1;
    const volatile unsigned char* bytes = payload;
    for (size_t i = 0; i < PAYLOAD_PAGES * PAGE_BYTES; ++i) zero &= bytes[i] == 0;
    REQUIRE(zero, "prefault preserves zero-filled payload including rounded tail");

    struct mapping observed;
    REQUIRE(observe_mapping(payload, PAYLOAD_PAGES * PAGE_BYTES, &observed) == 0,
            "read real smaps mapping metadata");
    REQUIRE(observed.found && observed.covers_payload,
            "observed mapping covers the whole rounded payload");
    REQUIRE(observed.have_kernel && observed.kernel_kib == 4,
            "KernelPageSize is 4 kB");
    REQUIRE(observed.have_mmu && observed.mmu_kib == 4, "MMUPageSize is 4 kB");
    REQUIRE(observed.have_anonymous_huge && observed.anonymous_huge_kib == 0,
            "AnonHugePages is zero");
    REQUIRE(observed.no_huge && observed.locked && observed.dont_dump,
            "VmFlags includes nh, lo and dd");

    readonly = mmap(NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(readonly != MAP_FAILED, "allocate public buffer for read-only protection test");
    memset(readonly, 0x5a, PAGE_BYTES);
    REQUIRE(mprotect(readonly, PAGE_BYTES, PROT_READ) == 0,
            "make the public buffer genuinely read-only");
    REQUIRE(rx_secure_protect(readonly + 17, PAGE_BYTES - 34) == 0,
            "protect accepts an unaligned read-only input without writing to it");
    int unchanged = 1;
    const volatile unsigned char* read_bytes = readonly;
    for (size_t i = 0; i < PAGE_BYTES; ++i) unchanged &= read_bytes[i] == 0x5a;
    REQUIRE(unchanged, "read-only bytes remain unchanged");
    REQUIRE(getrlimit(RLIMIT_MEMLOCK, &after) == 0 &&
            before.rlim_cur == after.rlim_cur && before.rlim_max == after.rlim_max,
            "MEMLOCK soft and hard limits remain unchanged");
    result = 0;

cleanup:
    if (readonly != MAP_FAILED && munmap(readonly, PAGE_BYTES)) {
        fprintf(stderr, "FAIL: release read-only test mapping: %s\n", strerror(errno));
        result = 1;
    }
    if (payload) rx_secure_free(payload);
    if (!result)
        printf("PASS: %u real-kernel page-policy checks; small public buffers only; "
               "no full KDF, uniform TLB latency or permanent TLB residency claimed\n",
               checks);
    return result;
}
