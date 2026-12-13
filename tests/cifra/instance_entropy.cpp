// Synthetic descriptor and CSPRNG fixtures only; no running VM is modified.
#include "instance_entropy.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/magic.h>
#include <string>
#include <sys/stat.h>
#include <sys/vfs.h>

namespace {
constexpr int fd = 13;
const std::string good = "00112233445566778899aabbccddeeff\n";
std::string payload;
std::size_t offset, checks, reads, closes;
bool not_sysfs, untrusted_owner, writable, denied, interrupted, bad_close;
void reset(const std::string& bytes = good) {
    payload = bytes;
    offset = reads = closes = 0;
    not_sysfs = untrusted_owner = writable = denied = interrupted = bad_close = false;
}
void check(bool ok, const char* label) {
    ++checks;
    if (!ok) { std::fprintf(stderr, "FAIL %s\n", label); std::exit(1); }
}
}

extern "C" int __wrap_open(const char* path, int flags, ...) {
    check(std::strcmp(path, "/sys/firmware/rxc_vmgenid_v1") == 0, "fixed generation source");
    check((flags & (O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)) == (O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK),
          "safe descriptor flags");
    if (denied) { errno=EACCES; return -1; }
    return fd;
}
extern "C" int __wrap_fstat(int actual, struct stat* st) {
    check(actual == fd, "fstat only opened descriptor");
    st->st_uid = untrusted_owner ? 1000 : 0;
    st->st_mode = S_IFREG | 0444 | (writable ? 0020 : 0);
    return 0;
}
extern "C" int __wrap_fstatfs(int actual, struct statfs* st) {
    check(actual == fd, "fstatfs only opened descriptor");
    st->f_type = not_sysfs ? 0 : SYSFS_MAGIC;
    return 0;
}
extern "C" ssize_t __wrap_read(int actual, void* out, std::size_t bytes) {
    check(actual == fd && bytes <= 34, "bounded read from opened descriptor");
    ++reads;
    if (interrupted && reads == 1) { errno=EINTR; return -1; }
    const auto n=std::min({payload.size()-offset, bytes, std::size_t(8)});
    std::memcpy(out, payload.data()+offset, n);
    offset+=n;
    return n;
}
extern "C" int __wrap_close(int actual) {
    ++closes;
    check(actual == fd, "close same descriptor");
    if (bad_close) { errno=EIO; return -1; }
    return 0;
}
extern "C" ssize_t __wrap_rx_direct_getrandom(void* out, std::size_t bytes, unsigned flags) {
    check(bytes==64 && flags==0, "blocking kernel RNG with flags 0");
    std::memset(out, 0x42, bytes);
    return bytes;
}
int main() {
    std::array<uint8_t,16> id{};
    reset(); interrupted=true;
    check(rx_salt_generation_id(id.data())==1 && id.front()==0 && id.back()==0xff && closes==1,
          "valid identifier, split reads and EINTR");
    for (const auto& s : {std::string(32,'0')+"\n", std::string(32,'f')+"\n", good+"x",
                         good.substr(0,32), std::string("x")+good.substr(1)}) {
        reset(s); id.fill(0x77);
        check(rx_salt_generation_id(id.data())==-1 && closes==1 &&
              std::all_of(id.begin(),id.end(),[](uint8_t b){return b==0;}),
              "malformed or placeholder ID is not accepted");
    }
    reset(); not_sysfs=true;
    check(rx_salt_generation_id(id.data())==-1 && !reads && closes==1, "non-sysfs source refused");
    reset(); untrusted_owner=true;
    check(rx_salt_generation_id(id.data())==-1 && !reads, "unexpected owner refused");
    reset(); writable=true;
    check(rx_salt_generation_id(id.data())==-1 && !reads, "shared writable source refused");
    reset(); denied=true;
    check(rx_salt_generation_id(id.data())==-1 && errno==EACCES && !closes, "read denial never falls back");
    reset(); bad_close=true;
    check(rx_salt_generation_id(id.data())==-1 && closes==1 && errno==EIO, "no retry on close failure");
    std::array<uint8_t,64> random{};
    check(rx_salt_read_entropy(random.data(),random.size())==64 && random.back()==0x42,
          "RNG wrapper preserves bytes and result");
    std::printf("PASS %zu checks: generation source and blocking RNG fixtures\n", checks);
}
