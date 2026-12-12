/* Linux release: no best-effort or unprotected fallback. BSD-3-Clause. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "direct_syscalls.h"
#include "secure_memory.h"
#include "rx_dma_pool_uapi.h"
#if !defined(__linux__)
#error "RandomX-Cifra hardened release requires Linux; no insecure platform fallback"
#endif
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static pthread_once_t once = PTHREAD_ONCE_INIT;
/* Serialize POSIX fork with the temporary secretmem descriptor and VMA setup.
 * CLOEXEC alone does not prevent a concurrent fork from retaining the fd and
 * remapping the pool later. Raw clone/vfork are not supported library callers. */
static pthread_mutex_t secret_fork_mutex = PTHREAD_MUTEX_INITIALIZER;
static int ready;
static int fork_child_requires_exec;
static size_t page_size;
static const char* failure = "Protecao de memoria nao inicializada";
static __thread int no_new_privs_failed;
static const char* thp_policy = "not-inspected";
#define RX_PAGE_BYTES ((size_t)4096)
#if !defined(MADV_NOHUGEPAGE) || !defined(PR_SET_THP_DISABLE) || !defined(PR_GET_THP_DISABLE)
#error "RandomX-Cifra requires Linux THP policy controls; no unprotected fallback"
#endif
struct allocation { size_t length; size_t payload; uint64_t magic; };
#define RX_ALLOCATION_MAGIC UINT64_C(0x5258435345433931)

static inline void zero_bytes(void* memory, size_t size) {
#if defined(RXC_HERMETIC_BUILD) && defined(__x86_64__)
    // Keep the final zero pass in-line in the hermetic executable.
    __asm__ __volatile__("cld; rep stosb" : "+D"(memory), "+c"(size) : "a"(0) : "memory", "cc");
#else
    explicit_bzero(memory, size);
    __asm__ __volatile__("" : : "r"(memory) : "memory");
#endif
}

void rx_security_fatal(const char* message) {
    const char prefix[] = "Falha obrigatoria de seguranca: ";
    ssize_t ignored = write(STDERR_FILENO, prefix, sizeof(prefix)-1);
    ignored = write(STDERR_FILENO, message, strlen(message));
    ignored = write(STDERR_FILENO, "\n", 1);
    (void)ignored;
    _exit(74);
}

static int random_bytes(void* memory, size_t size) {
    unsigned char* p = (unsigned char*)memory;
    while (size) {
        size_t chunk = size > 262144 ? 262144 : size;
        ssize_t n = rx_direct_getrandom(p, chunk, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += (size_t)n;
        size -= (size_t)n;
    }
    return 0;
}

void rx_secure_random(void* memory, size_t size) {
    if (random_bytes(memory, size)) {
        zero_bytes(memory, size);
        rx_security_fatal("CSPRNG getrandom indisponivel; buffer zerado");
    }
}

void rx_secure_wipe(void* memory, size_t size) {
    if (!size) return;
    /* Keep RNG staging separate from secretmem. Copy only fresh random
     * bytes into the target using CPU stores; never copy its secrets out.
     * Complete the ENTIRE random pass before the ENTIRE zero pass. */
    unsigned char staging[4096];
    unsigned char* target = (unsigned char*)memory;
    size_t offset = 0;
    int failed = 0;
    while (offset < size) {
        size_t chunk = size-offset < sizeof(staging) ? size-offset : sizeof(staging);
        if (random_bytes(staging, chunk)) { failed = 1; break; }
        memcpy(target+offset, staging, chunk);
        offset += chunk;
    }
    zero_bytes(staging, sizeof(staging));
    /* Both stores must occur, even with LTO, and zeroing must survive RNG errors. */
    __asm__ __volatile__("" : : "r"(memory) : "memory");
    zero_bytes(memory, size);
    if (failed) rx_security_fatal("CSPRNG falhou na limpeza; zeros aplicados; operacao interrompida");
}

int rx_security_require_no_new_privs(void) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0 ||
        prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL) != 1) {
        no_new_privs_failed = 1;
        return -1;
    }
    no_new_privs_failed = 0;
    return 0;
}

int rx_security_disable_dumps(void) {
    if (rx_security_require_no_new_privs()) return -1;
    struct rlimit core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &core) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) ||
        prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) {
        failure = "Nao foi possivel desativar core dumps"; return -1;
    }
    return 0;
}

/* Diagnostic only: global THP policy need not be changed. Per-process and
 * per-mapping controls below remain mandatory even when sysfs says never.
 * Expose only a fixed status, never arbitrary file contents. */
static void inspect_thp_policy(void) {
    FILE* input = fopen("/sys/kernel/mm/transparent_hugepage/enabled", "re");
    if (!input) { thp_policy = "unavailable"; return; }
    char value[256];
    size_t count = fread(value, 1, sizeof(value)-1, input);
    int failed = ferror(input);
    int extra = fgetc(input);
    if (ferror(input)) failed = 1;
    if (fclose(input)) failed = 1;
    value[count] = '\0';
    if (failed || extra != EOF || memchr(value, '\0', count)) {
        thp_policy = "unrecognized"; return;
    }
    char* first = strchr(value, '[');
    char* last = first ? strchr(first, ']') : NULL;
    if (!first || !last || strchr(first+1, '[') || strchr(last+1, ']') ||
        (first != value && first[-1] != ' ' && first[-1] != '\t') ||
        (last[1] && last[1] != ' ' && last[1] != '\t' && last[1] != '\n')) {
        thp_policy = "unrecognized"; return;
    }
    *last = '\0';
    if (!strcmp(first+1, "always")) thp_policy = "always";
    else if (!strcmp(first+1, "madvise")) thp_policy = "madvise";
    else if (!strcmp(first+1, "never")) thp_policy = "never";
    else thp_policy = "unrecognized";
}

static void secret_fork_prepare(void) {
    if (pthread_mutex_lock(&secret_fork_mutex))
        rx_security_fatal("Falha ao serializar fork com memoria secreta");
}
static void secret_fork_release(void) {
    if (pthread_mutex_unlock(&secret_fork_mutex))
        rx_security_fatal("Falha ao liberar serializacao de memoria secreta");
}
static void secret_fork_child(void) {
    /* Linux does not inherit mlockall into the child. Its completed once flag
     * must never authorize protected work using the parent's memory policy.
     * Keep the child fail closed until exec establishes a fresh process. */
    ready = 0;
    fork_child_requires_exec = 1;
    no_new_privs_failed = 0;
    failure = "Processo filho requer exec antes de usar memoria protegida";
    secret_fork_release();
}

struct pending_secret { int fd; void* base; size_t length; };
/* Also runs on deferred pthread cancellation: no caller secret has been
 * admitted yet, but the descriptor, mapping and fork lock must be released. */
static void discard_pending_secret(void* opaque) {
    struct pending_secret* pending = opaque;
    int saved = errno;
    if (pending->fd >= 0) (void)rx_direct_close(pending->fd);
    if (pending->base != MAP_FAILED &&
        rx_direct_munmap(pending->base, pending->length))
        rx_security_fatal("Falha ao liberar alocacao secreta incompleta");
    secret_fork_release();
    errno = saved;
}

static void initialize(void) {
    long p = sysconf(_SC_PAGESIZE);
    if (p != (long)RX_PAGE_BYTES) {
        failure = "Politica de memoria exige paginas nativas de 4096 bytes";
        return;
    }
    page_size = (size_t)p;
    if (pthread_atfork(secret_fork_prepare, secret_fork_release, secret_fork_child)) {
        failure = "Nao foi possivel proteger memoria secreta durante fork";
        return;
    }
    if(rx_security_disable_dumps())return;
    /* MCL_CURRENT/MCL_FUTURE may fault pages before a later madvise. Disable
     * THP first, including for future mmap/brk/thread stacks, and verify it.
     * This does not claim to split huge pages that predate initialization. */
    if (prctl(PR_SET_THP_DISABLE, 1UL, 0UL, 0UL, 0UL) ||
        prctl(PR_GET_THP_DISABLE, 0UL, 0UL, 0UL, 0UL) != 1) {
        failure = "Nao foi possivel desativar e verificar THP neste processo";
        return;
    }
    inspect_thp_policy();
    /* Cover existing writable globals, heap, main stack and loader mappings. */
    FILE* maps = fopen("/proc/self/maps", "re");
    if (!maps) { failure = "Nao foi possivel inspecionar /proc/self/maps"; return; }
    char line[1024], permissions[5];
    unsigned long first, last;
    int failed = 0;
    while (fgets(line, sizeof(line), maps)) {
        /* Paths may be long; only the first fields are relevant. */
        if (!strchr(line, '\n')) { int c; do { c=fgetc(maps); } while(c!='\n' && c!=EOF); }
        if (sscanf(line, "%lx-%lx %4s", &first, &last, permissions) != 3) {
            failed = 1; break;
        }
        if (permissions[1] == 'w' &&
            rx_direct_madvise((void*)first, last-first, MADV_DONTDUMP)) { failed = 1; break; }
    }
    if (ferror(maps)) failed = 1;
    fclose(maps);
    if (failed) { failure = "MADV_DONTDUMP obrigatorio falhou"; return; }
    /* Future allocations and growing stacks must also remain resident. */
    if (rx_direct_mlockall(MCL_CURRENT | MCL_FUTURE)) {
        failure = "mlockall obrigatorio falhou: ajuste RLIMIT_MEMLOCK e a RAM disponivel";
        return;
    }
    ready = 1;
}

int rx_security_init(void) {
    if (fork_child_requires_exec) { errno = EPERM; return -1; }
    /* NNP belongs to the caller, whereas pthread_once only guards the global
     * memory policy. A previously successful initializer cannot bypass NNP. */
    if (rx_security_require_no_new_privs()) return -1;
    if (pthread_once(&once, initialize)) return -1;
    return ready ? 0 : -1;
}
const char* rx_security_error(void) {
    return no_new_privs_failed ? "NO_NEW_PRIVS obrigatorio nao foi ativado/verificado" : failure;
}
const char* rx_security_thp_policy(void) { return thp_policy; }

int rx_secure_protect(void* memory, size_t size) {
    if (rx_security_init()) return -1;
    if (!size) return 0;
    if (!memory) { errno = EINVAL; return -1; }
    uintptr_t address = (uintptr_t)memory;
    size_t offset = address % page_size;
    if (size-1 > UINTPTR_MAX-address || size > SIZE_MAX-offset ||
        size+offset > SIZE_MAX-(page_size-1)) { errno = ENOMEM; return -1; }
    void* start = (void*)(address-offset);
    size_t span = (size+offset+page_size-1)/page_size*page_size;
    if (rx_direct_madvise(start, span, MADV_NOHUGEPAGE) ||
        rx_direct_madvise(start, span, MADV_DONTDUMP) || rx_direct_mlock(start, span)) return -1;
    /* Existing inputs can be read-only literals or mappings. Protection must
     * never write through these pointers; prefault only fresh allocations. */
    return 0;
}

static pthread_once_t ksm_probe_once=PTHREAD_ONCE_INIT;
static int ksm_advice_absent;
static void observe_ksm_support(void){
    // Probe only a disposable anonymous page, never any live secret or DMA
    // mapping. A kernel that does support KSM accepts MADV_MERGEABLE here.
    void* cell=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(cell==MAP_FAILED)return;
    int rc=madvise(cell,4096,MADV_MERGEABLE), saved=errno;
    if(munmap(cell,4096))return;
    if(rc<0&&saved==EINVAL)ksm_advice_absent=1;
}
int rx_require_unmergeable(void* memory,size_t bytes){
    if(!rx_direct_madvise(memory,bytes,MADV_UNMERGEABLE))return 0;
    if(errno!=EINVAL)return -1;
    // EINVAL alone is not enough: special VMAs may reject advice even on a
    // host with KSM. Also refuse a process-wide merge request (Linux 6.4+).
    if(pthread_once(&ksm_probe_once,observe_ksm_support)||!ksm_advice_absent){
        errno=ENOTSUP;return -1;
    }
    const int merge=prctl(PR_GET_MEMORY_MERGE,0,0,0,0);
    if(merge==0||(merge<0&&errno==EINVAL))return 0;
    errno=ENOTSUP;return -1;
}
void* rx_secure_alloc(size_t size) {
    if (rx_security_init()) return NULL;
    if (!size) size = 1;
    if (size > SIZE_MAX-2*page_size) { errno = ENOMEM; return NULL; }
    size_t payload = (size+page_size-1)/page_size*page_size;
    size_t length = payload+page_size;
    void* base = rx_direct_mmap(NULL, length, PROT_READ|PROT_WRITE,
                      MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return NULL;
    if (rx_secure_protect(base, length)) {
        int saved = errno;
        rx_direct_munmap(base, length);
        errno = saved;
        return NULL;
    }
    /* Fault every new 4 KiB page with an observable read and write, preserving
     * mmap's zero-initialized bytes. This is prefaulting, not a guarantee that
     * all translations remain in the finite TLB or have equal access latency. */
    volatile unsigned char* pages = (volatile unsigned char*)base;
    for (size_t offset = 0; offset < length; offset += page_size) {
        unsigned char original = pages[offset];
        pages[offset] = original;
    }
    struct allocation* header = (struct allocation*)base;
    header->length = length; header->payload = payload; header->magic = RX_ALLOCATION_MAGIC;
    return (unsigned char*)base+page_size;
}

/* Verify the observed VMA as well as the syscall result. Sandboxed or emulated
 * kernels may expose memfd_secret without the upstream protection semantics.
 * No secret data is placed in the mapping until these checks succeed. */
struct mapping_stream { FILE* file; int close_result; };
static void close_mapping_stream(void* opaque) {
    struct mapping_stream* stream = opaque;
    stream->close_result = fclose(stream->file);
}
static int verify_secret_mapping(void* base, size_t length, int reserved) {
    FILE* input = fopen("/proc/self/smaps", "re");
    if (!input) return -1;
    char line[1024];
    unsigned long first, last;
    int selected = 0, verified = 0;
    struct mapping_stream stream = { input, 0 };
    pthread_cleanup_push(close_mapping_stream, &stream);
    while (fgets(line, sizeof(line), input)) {
        if (!strchr(line, '\n')) break;
        if (sscanf(line, "%lx-%lx", &first, &last) == 2)
            selected = first == (uintptr_t)base && last-first == length;
        if (selected && !strncmp(line, "VmFlags:", 8)) {
            verified = strstr(line, " dd ") && strstr(line, " nh ") && strstr(line, " dc ") &&
                       !strstr(line, " mg ") &&
                       (reserved ? (strstr(line, " io ") && strstr(line, " pf ") &&
                                    strstr(line, " de ")) : strstr(line, " lo ") != NULL);
            break;
        }
    }
    if (ferror(input)) verified = 0;
    pthread_cleanup_pop(1);
    if (stream.close_result) verified = 0;
    if (!verified) { errno = ENOTSUP; return -1; }
    /* secretmem denies GUP, not every CPU copy_to_user/copy_from_user path.
     * getrandom/write can succeed on genuine secretmem and are not probes of
     * this property. First prove this process can use process_vm_readv on
     * ordinary memory, then require EFAULT on the not-yet-secret allocation.
     * The control prevents a syscall-wide denial from masquerading as GUP
     * exclusion. No user secret exists in either buffer at this point. */
    unsigned char control = 0x5a, observed = 0;
    struct iovec local = { &observed, 1 }, remote = { &control, 1 };
    pid_t self = getpid();
    if (rx_direct_process_vm_readv(self,&local,1,&remote,1,0) != 1 ||
        observed != control) {
        errno = ENOTSUP; return -1;
    }
    remote.iov_base = base;
    errno = 0;
    if (rx_direct_process_vm_readv(self,&local,1,&remote,1,0) != -1 || errno != EFAULT) {
        errno = ENOTSUP; return -1;
    }
    return 0;
}

void* rx_secure_alloc_secret(size_t size) {
    if (rx_security_init()) return NULL;
    if (!size) size = 1;
    if (size > SIZE_MAX-2*page_size) { errno = ENOMEM; return NULL; }
    size_t payload = (size+page_size-1)/page_size*page_size;
    size_t length = payload+page_size;
    off_t extent = (off_t)length;
    if (extent <= 0 || (uintmax_t)extent != (uintmax_t)length) {
        errno = EOVERFLOW; return NULL;
    }
    struct rlimit locked_limit;
    if (getrlimit(RLIMIT_MEMLOCK, &locked_limit)) return NULL;
    if (locked_limit.rlim_cur != RLIM_INFINITY &&
        (uintmax_t)length > (uintmax_t)locked_limit.rlim_cur) {
        errno = ENOMEM; return NULL;
    }
    int error = pthread_mutex_lock(&secret_fork_mutex);
    if (error) { errno = error; return NULL; }
    void* result = NULL;
    struct pending_secret pending = { -1, MAP_FAILED, length };
    pthread_cleanup_push(discard_pending_secret, &pending);
    pending.fd = rx_direct_memfd_secret(O_CLOEXEC);
    if (pending.fd < 0) goto finished;
    if (rx_direct_ftruncate(pending.fd, extent)) goto finished;
    pending.base = rx_direct_mmap(NULL, length, PROT_READ|PROT_WRITE,
                                  MAP_SHARED, pending.fd, 0);
    if (pending.base == MAP_FAILED) goto finished;
    /* VM_LOCKED is charged to RLIMIT_MEMLOCK by Linux and remains until
     * munmap after erasure. A second mlock on secretmem is not supported. */
    if (rx_direct_madvise(pending.base, length, MADV_NOHUGEPAGE) ||
        rx_direct_madvise(pending.base, length, MADV_DONTDUMP) ||
        rx_direct_madvise(pending.base, length, MADV_DONTFORK)) goto finished;
    if (rx_require_unmergeable(pending.base, length) ||
        verify_secret_mapping(pending.base, length, 0)) goto finished;
    {
        int owned = pending.fd;
        pending.fd = -1; /* Linux close errors are never retried. */
        if (rx_direct_close(owned)) goto finished;
    }
    {
        volatile unsigned char* pages = (volatile unsigned char*)pending.base;
        for (size_t offset = 0; offset < length; offset += page_size) {
            unsigned char original = pages[offset];
            pages[offset] = original;
        }
        struct allocation* header = (struct allocation*)pending.base;
        header->length = length; header->payload = payload; header->magic = RX_ALLOCATION_MAGIC;
        result = (unsigned char*)pending.base+page_size;
        pending.base = MAP_FAILED; /* Transfer ownership only after admission. */
    }
finished:
    pthread_cleanup_pop(1); /* Close/unmap on failure; unlock on every path. */
    return result;
}


void* rx_dma_reservation_acquire(size_t bytes) {
    if (rx_security_init()) return NULL;
    if (!bytes || bytes % RX_PAGE_BYTES) { errno = EINVAL; return NULL; }

    struct rlimit limit;
    if (getrlimit(RLIMIT_MEMLOCK, &limit)) return NULL;
    if (limit.rlim_cur != RLIM_INFINITY && (uintmax_t)bytes > (uintmax_t)limit.rlim_cur) {
        errno = ENOMEM; return NULL;
    }

    const int error = pthread_mutex_lock(&secret_fork_mutex);
    if (error) { errno = error; return NULL; }
    void* result = NULL;
    int saved_errno = 0;
    struct pending_secret pending = { -1, MAP_FAILED, bytes };
    pthread_cleanup_push(discard_pending_secret, &pending);

    do {
        pending.fd = open(RX_DMA_POOL_DEVICE, O_RDWR|O_NOFOLLOW|O_CLOEXEC);
    } while (pending.fd < 0 && errno == EINTR);
    if (pending.fd < 0) goto finished;
    struct stat st;
    if (fstat(pending.fd, &st)) goto finished;
    if (!S_ISCHR(st.st_mode) || st.st_uid != 0) { errno = ENODEV; goto finished; }

    struct rx_dma_pool_request request = { bytes, RX_DMA_POOL_ABI, 0 };
    /* The request is not retried: an interrupted call may have acquired a
     * lease. Closing the descriptor safely rolls back an uncertain outcome. */
    if (ioctl(pending.fd, RX_DMA_POOL_ACQUIRE, &request)) goto finished;
    if (request.bytes != bytes || request.abi != RX_DMA_POOL_ABI ||
        request.properties != RX_DMA_POOL_CONTINUOUS) {
        errno = ENOTSUP; goto finished;
    }
    uint64_t address_draw=0;
    rx_secure_random(&address_draw,sizeof(address_draw));
    uintptr_t address_hint=UINT64_C(0x10000000000)+
        ((address_draw&((UINT64_C(1)<<31)-1))*RX_PAGE_BYTES);
    pending.base = rx_direct_mmap((void*)address_hint,bytes,PROT_READ|PROT_WRITE,MAP_SHARED,pending.fd,0);
    if (pending.base == MAP_FAILED) goto finished;
    /* Verify independent CPU properties; these are not DMA evidence. The
     * kernel sets the no-fork/no-dump flags before mmap returns. */
    if (rx_require_unmergeable(pending.base, bytes) ||
        verify_secret_mapping(pending.base, bytes, 1)) goto finished;
    {
        const int owned = pending.fd;
        pending.fd = -1;
        if (rx_direct_close(owned)) goto finished;
    }
    result = pending.base;
    pending.base = MAP_FAILED; /* The VMA now owns the kernel file reference. */
finished:
    saved_errno = errno;
    pthread_cleanup_pop(1);
    errno = saved_errno;
    return result;
}

void rx_dma_reservation_release(void* memory, size_t bytes) {
    if (!memory) return;
    if (!bytes || bytes % RX_PAGE_BYTES) rx_security_fatal("Extensao de reserva DMA invalida");
    /* Repeat erasure in application order. The kernel independently erases
     * at final release, including after SIGKILL or partial VMA teardown. */
    rx_secure_wipe(memory, bytes);
    if (rx_direct_munmap(memory, bytes)) rx_security_fatal("Falha ao liberar reserva DMA");
}

void rx_secure_free(void* memory) {
    if (!memory) return;
    struct allocation* header = (struct allocation*)((unsigned char*)memory-page_size);
    if (header->magic != RX_ALLOCATION_MAGIC) rx_security_fatal("Alocacao segura invalida");
    size_t length = header->length, payload = header->payload;
    rx_secure_wipe(memory, payload);
    rx_secure_wipe(header, page_size);
    /* munmap releases the page locks only after both erasure passes finished. */
    if (rx_direct_munmap(header, length)) rx_security_fatal("Falha ao liberar memoria protegida");
}
