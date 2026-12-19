/* Test-only Linux x86-64 runner: kill the child on any networking syscall.
 * No privileges required. The filter remains active across exec and children.
 */
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define BLOCK(name) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##name, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)

int main(int argc, char **argv) {
    if (argc < 2) { fputs("usage: offline-runner PROGRAM [ARGS...]\n", stderr); return 1; }
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BLOCK(socket), BLOCK(socketpair), BLOCK(connect), BLOCK(accept),
        BLOCK(accept4), BLOCK(bind), BLOCK(listen), BLOCK(sendto), BLOCK(recvfrom),
        BLOCK(sendmsg), BLOCK(recvmsg), BLOCK(sendmmsg), BLOCK(recvmmsg),
        BLOCK(shutdown), BLOCK(setsockopt), BLOCK(getsockopt),
        BLOCK(getpeername), BLOCK(getsockname),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program = { sizeof(filter)/sizeof(filter[0]), filter };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program)) {
        perror("offline filter"); return 1;
    }
    execvp(argv[1], argv+1);
    perror("offline exec"); return 1;
}
