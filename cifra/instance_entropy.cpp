#include "instance_entropy.hpp"
#include "direct_syscalls.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#if defined(__i386__) || defined(__x86_64__)
#include <cpuid.h>
#endif

namespace {
bool require_vm_generation() {
#if defined(__i386__) || defined(__x86_64__)
    unsigned eax, ebx, ecx, edx;
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) return true;
    return (ecx & (1U << 31)) != 0;
#else
    return true; // Unsupported native detection: no assumption of bare metal.
#endif
}
int nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}
}

int rx_salt_generation_id(std::uint8_t id[RX_SALT_VM_ID_BYTES]) {
    if (!id) { errno = EINVAL; return -1; }
    std::memset(id, 0, RX_SALT_VM_ID_BYTES);
    int fd;
    do {
        fd = open("/sys/firmware/rxc_vmgenid_v1", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return errno == ENOENT && !require_vm_generation() ? 0 : -1;

    char data[2 * RX_SALT_VM_ID_BYTES + 2] = {};
    struct stat st{};
    struct statfs fs{};
    std::size_t used = 0;
    int error = 0;
    if (fstat(fd, &st) || fstatfs(fd, &fs)) error = errno;
    else if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
             (st.st_mode & (S_IWGRP | S_IWOTH)) || fs.f_type != SYSFS_MAGIC)
        error = ENODEV;
    while (!error && used < sizeof(data)) {
        const ssize_t n = read(fd, data + used, sizeof(data) - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { error = errno; break; }
        if (!n) break;
        used += static_cast<std::size_t>(n);
    }
    if (close(fd) && !error) error = errno;
    if (error) { errno = error; return -1; }
    if (used != sizeof(data) - 1 || data[used - 1] != '\n') { errno = EINVAL; return -1; }

    std::uint8_t parsed[RX_SALT_VM_ID_BYTES] = {};
    bool zero = true, ones = true;
    for (std::size_t i = 0; i < RX_SALT_VM_ID_BYTES; ++i) {
        const int high = nibble(data[2 * i]), low = nibble(data[2 * i + 1]);
        if (high < 0 || low < 0) { errno = EINVAL; return -1; }
        parsed[i] = static_cast<std::uint8_t>((high << 4) | low);
        zero &= parsed[i] == 0;
        ones &= parsed[i] == 0xff;
    }
    if (zero || ones) { errno = EINVAL; return -1; }
    std::memcpy(id, parsed, sizeof(parsed));
    return 1;
}

ssize_t rx_salt_read_entropy(void* buffer, std::size_t bytes) {
    // Flags zero: wait for the Linux CRNG to be ready. Never GRND_INSECURE.
    return rx_direct_getrandom(buffer, bytes, 0);
}
