/* Reconstructed 2026-11-04 from retained #41.R3 contract and patch fragments.
 * These are new test sources, not recovered original bytes. Every case forks:
 * no_new_privs is irreversible. Only mlockall is stubbed for initialization;
 * THP, dump controls and MADV_DONTDUMP continue to use the real kernel. */
#define _GNU_SOURCE 1
#include "secure_memory.h"
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

enum fault_mode { NATIVE, SET_NEGATIVE, SET_POSITIVE, GET_NEGATIVE, GET_ZERO, GET_TWO };
static __thread enum fault_mode fault;
static __thread unsigned set_calls, get_calls, resource_calls, bad_arguments;
static unsigned lock_calls, bad_lock_flags, checks;
int __real_prctl(int, ...);
int __real_setrlimit(__rlimit_resource_t, const struct rlimit*);

int __wrap_prctl(int option, ...) {
    if (option == PR_SET_NO_NEW_PRIVS || option == PR_GET_NO_NEW_PRIVS ||
        option == PR_SET_THP_DISABLE) {
        va_list args;
        unsigned long a, b, c, d;
        va_start(args, option);
        a = va_arg(args, unsigned long); b = va_arg(args, unsigned long);
        c = va_arg(args, unsigned long); d = va_arg(args, unsigned long);
        va_end(args);
        const unsigned long expected = option == PR_GET_NO_NEW_PRIVS ? 0UL : 1UL;
        if (a != expected || b || c || d) {
            ++bad_arguments; errno = EINVAL; return -1;
        }
        if (option == PR_SET_NO_NEW_PRIVS) {
            ++set_calls;
            if (fault == SET_NEGATIVE) { errno = EPERM; return -1; }
            if (fault == SET_POSITIVE) return 1;
        }
        if (option == PR_GET_NO_NEW_PRIVS) {
            ++get_calls;
            if (fault == GET_NEGATIVE) { errno = EINVAL; return -1; }
            if (fault == GET_ZERO) return 0;
            if (fault == GET_TWO) return 2;
        }
        return __real_prctl(option, a, b, c, d);
    }
    /* Existing dump-control calls use int zeros. Do not read those varargs
     * as unsigned long; forward their known zero-valued contract instead. */
    if (option == PR_SET_DUMPABLE || option == PR_GET_DUMPABLE ||
        option == PR_GET_THP_DISABLE)
        return __real_prctl(option, 0UL, 0UL, 0UL, 0UL);
    errno = EINVAL;
    return -1;
}

int __wrap_setrlimit(__rlimit_resource_t resource, const struct rlimit* value) {
    ++resource_calls;
    return __real_setrlimit(resource, value);
}

int __wrap_rx_direct_mlockall(int flags) {
    ++lock_calls;
    if (flags != (MCL_CURRENT | MCL_FUTURE)) {
        ++bad_lock_flags; errno = EINVAL; return -1;
    }
    return 0;
}

static void check(int condition, const char* label) {
    ++checks;
    if (!condition) {
        fprintf(stderr, "FAIL %s (errno=%d; diagnostic=%s)\n", label,
                errno, rx_security_error());
        _exit(1);
    }
}

static int kernel_flag(void) {
    return __real_prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL);
}

static void kernel_case(void) {
    int initial = kernel_flag();
    check(initial == 0 || initial == 1, "kernel flag initially readable");
    check(rx_security_require_no_new_privs() == 0, "native helper succeeds");
    check(set_calls == 1 && get_calls == 1 && bad_arguments == 0,
          "native helper supplies exact unsigned-long arguments");
    check(kernel_flag() == 1, "real kernel flag is one");
    check(resource_calls == 0 && lock_calls == 0,
          "helper has no core-limit or MEMLOCK dependency");
    check(strstr(rx_security_error(), "NO_NEW_PRIVS") == NULL,
          "successful helper leaves no NNP failure diagnostic");
    pid_t child = fork();
    check(child >= 0, "fork for flag inheritance");
    if (child == 0) _exit(kernel_flag() == 1 ? 0 : 1);
    int status;
    check(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
          WEXITSTATUS(status) == 0, "child inherits real flag");
    dprintf(STDOUT_FILENO, "native initial_no_new_privs=%d; observed_final=1\n", initial);
}

static void failed_case(enum fault_mode mode) {
    fault = mode;
    check(rx_security_require_no_new_privs() == -1, "helper rejects failed or unexpected result");
    check(set_calls == 1 && bad_arguments == 0, "SET arguments preserved");
    check(get_calls == ((mode == SET_NEGATIVE || mode == SET_POSITIVE) ? 0U : 1U),
          "GET reached only after successful SET");
    check(strstr(rx_security_error(), "NO_NEW_PRIVS") != NULL, "specific thread diagnostic");
    check(rx_security_disable_dumps() == -1, "disable_dumps rejects NNP failure");
    check(resource_calls == 0, "disable_dumps fails before setrlimit");
    check(rx_security_init() == -1, "init rejects before pthread_once initialization");
    check(lock_calls == 0 && resource_calls == 0, "no initialization side effects after failure");
    unsigned char dummy[32];
    check(rx_secure_alloc(sizeof dummy) == NULL, "allocation rejected after NNP failure");
    check(rx_secure_protect(dummy, sizeof dummy) == -1, "protection rejected after NNP failure");
    check(bad_arguments == 0, "all guarded entries use exact arguments");
    fault = NATIVE;
    check(rx_security_init() == 0, "earlier guard failure did not consume pthread_once");
    check(lock_calls == 1 && bad_lock_flags == 0, "real initialization reached once after recovery");
    check(strstr(rx_security_error(), "NO_NEW_PRIVS") == NULL, "successful retry clears thread diagnostic");
}

static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static int released;
struct worker_result { int init_status, allocation_denied, specific_error, actual_flag;
                       unsigned sets, gets, argument_errors; };

static void* preexisting_worker(void* opaque) {
    struct worker_result* result = opaque;
    pthread_mutex_lock(&gate);
    while (!released) pthread_cond_wait(&changed, &gate);
    pthread_mutex_unlock(&gate);
    fault = GET_ZERO;
    result->init_status = rx_security_init();
    result->allocation_denied = rx_secure_alloc(32) == NULL;
    result->specific_error = strstr(rx_security_error(), "NO_NEW_PRIVS") != NULL;
    result->actual_flag = kernel_flag();
    result->sets = set_calls; result->gets = get_calls;
    result->argument_errors = bad_arguments;
    return NULL;
}

static void initialized_case(void) {
    pthread_t worker;
    struct worker_result result = {0};
    check(pthread_create(&worker, NULL, preexisting_worker, &result) == 0,
          "worker created before initialization");
    check(rx_security_init() == 0, "initialize with real dump, THP and advice controls");
    check(lock_calls == 1 && bad_lock_flags == 0 && bad_arguments == 0,
          "initialization executed exactly once with original lock flags");
    check(__real_prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 0,
          "dump control remains active");
    check(__real_prctl(PR_GET_THP_DISABLE, 0UL, 0UL, 0UL, 0UL) == 1,
          "THP control remains active");
    pthread_mutex_lock(&gate);
    released = 1; pthread_cond_signal(&changed);
    pthread_mutex_unlock(&gate);
    check(pthread_join(worker, NULL) == 0, "worker joined");
    check(result.init_status == -1 && result.allocation_denied,
          "preexisting worker checked after pthread_once completed");
    check(result.sets == 2 && result.gets == 2 && result.argument_errors == 0,
          "each worker entry checks its own thread");
    check(result.actual_flag == 1 && result.specific_error,
          "worker real flag set while mocked GET failure remains fatal");
    check(strstr(rx_security_error(), "NO_NEW_PRIVS") == NULL,
          "worker failure does not contaminate main diagnostic");
    unsigned before_set = set_calls, before_get = get_calls;
    fault = GET_TWO;
    check(rx_security_init() == -1, "same thread is checked after completed once");
    check(set_calls == before_set + 1 && get_calls == before_get + 1,
          "completed once does not bypass per-thread SET and GET");
    check(strstr(rx_security_error(), "NO_NEW_PRIVS") != NULL, "main owns its failure diagnostic");
    check(lock_calls == 1, "failed post-once call does not reinitialize");
    fault = NATIVE;
    check(rx_security_init() == 0 && lock_calls == 1, "successful post-once retry uses initialized state");
    check(strstr(rx_security_error(), "NO_NEW_PRIVS") == NULL, "main diagnostic clears on success");
}

static void run(const char* label, int mode) {
    pid_t child = fork();
    if (child < 0) { perror("fork"); exit(1); }
    if (child == 0) {
        checks = 0;
        if (mode == -1) kernel_case();
        else if (mode == -2) initialized_case();
        else failed_case((enum fault_mode)mode);
        dprintf(STDOUT_FILENO, "PASS %s (%u checks)\n", label, checks);
        _exit(0);
    }
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) {
        fprintf(stderr, "FAIL subprocess %s\n", label); exit(1);
    }
}

int main(void) {
    run("kernel-state-and-inheritance", -1);
    run("SET-negative", SET_NEGATIVE);
    run("SET-positive", SET_POSITIVE);
    run("GET-negative", GET_NEGATIVE);
    run("GET-zero", GET_ZERO);
    run("GET-two", GET_TWO);
    run("once-and-thread-local-diagnostics", -2);
    puts("PASS 7 NNP scenarios; mlockall fixture does not certify MEMLOCK or ptrace isolation");
    return 0;
}
