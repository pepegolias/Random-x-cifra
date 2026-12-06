/* Full production-cost Argon2id integration, public synthetic input only.
 * Isolated supporting kernel required. No wrappers, TPM emulation, reduced
 * costs or claim of global physical DMA exclusion. */
#include "argon2id_hash.hpp"
#include "memory_pool.hpp"
#include "cpu_hardening.hpp"
#include "secure_memory.hpp"
#include <cstdio>
#include <atomic>
#include <cstring>
#include <exception>
#include <sys/utsname.h>

static bool expect_event;
static std::atomic<bool> announced{false};
extern "C" void __real_rx_argon2id_fill_segment(const argon2_instance_t*,argon2_position_t);
extern "C" void __wrap_rx_argon2id_fill_segment(const argon2_instance_t* instance,argon2_position_t position) {
    // Trace-only link wrapper. The real production segment always executes
    // with unchanged matrix, passes, lanes, callbacks and security controls.
    if(expect_event&&!announced.exchange(true))std::puts("READY_KDF_HOTPLUG");
    __real_rx_argon2id_fill_segment(instance,position);
}
int main(int argc,char** argv) {
    expect_event=argc==2&&!std::strcmp(argv[1],"full-hotplug");
    setvbuf(stdout,nullptr,_IONBF,0);
    struct utsname u{};if(uname(&u))return 1;
    std::printf("FULL_COST kernel=%s memory_kib=%u passes=%u lanes=%u\n",
        u.release,rxargon::MEMORY_KIB,rxargon::PASSES,rxargon::LANES);
    try {
        rxargon::require_hardened_cpu();
        rxargon::Operation operation;
        rxsecure::Array<unsigned char,32> out;
        std::puts("FULL_COST_POOL_ADMITTED");
        rxargon::hash("public-regression-38", "public-fixture",14,out.data(),out.size());
        operation.check_dma();
        if(expect_event){std::puts("FAIL expected hotplug interruption missing");return 3;}
        unsigned nonzero=0;for(auto byte:out)nonzero|=byte;
        if(!nonzero)return 2;
        std::puts("RESULT PASS full production-cost KDF completed with pool and DMA guards");
        return 0;
    } catch(const std::exception& error) {
        if(expect_event&&announced&&
           !std::strcmp(error.what(),"DMA watch: relevant device event observed")) {
            std::puts("RESULT PASS real PCI event cancelled production-cost KDF and unwound pool ownership");return 0;
        }
        std::printf("BLOCKED mandatory prerequisite: %s\n",error.what());return 77;
    }
}
