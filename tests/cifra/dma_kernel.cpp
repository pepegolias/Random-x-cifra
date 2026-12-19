/* Production sysfs preflight and netlink watcher in an isolated kernel guest.
 * QMP changes virtual PCI topology. No physical DMA or KDF is exercised. */
#include "platform_dma.hpp"
#include "dma_watch.hpp"
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <string>
#include <sys/utsname.h>
#include <unistd.h>
int main(int argc,char** argv) {
    setvbuf(stdout,nullptr,_IONBF,0);
    if(argc!=2)return 2;
    struct utsname u{};if(uname(&u))return 3;
    if(!std::strcmp(argv[1],"policy")) {
        // Newer distribution kernels may build virtio-balloon in. Release
        // this guest-only test driver before opening the event observer;
        // Linux correctly refuses changing the domain of a bound device.
        int fd=open("/sys/bus/pci/devices/0000:01:00.0/driver/unbind",O_WRONLY|O_CLOEXEC);
        if(fd>=0){const ssize_t n=write(fd,"0000:01:00.0",12);close(fd);if(n!=12)return 16;}
        else if(errno!=ENOENT)return 17;
    }
    auto snapshot=rxplatform::inspect_linux_dma();
    int status=rxplatform::evaluate_dma(snapshot);
    std::printf("DMA_KERNEL release=%s preflight=%d groups=%zu thunderbolt_domains=%zu\n",
        u.release,status,snapshot.groups.size(),snapshot.domains.size());
    for(const auto& g:snapshot.groups)
        std::printf("GROUP id=%s type=%s devices=%zu\n",g.name.c_str(),g.type.c_str(),g.devices);
    if(!std::strcmp(argv[1],"identity")) {
        if(status!=rxplatform::iommu_passthrough)return 4;
        std::puts("RESULT PASS identity domains refused");return 0;
    }
    if(status!=rxplatform::dma_ok)return 5;
    try {
        rxplatform::DmaWatch watch;watch.check();
        if(!std::strcmp(argv[1],"policy")) {
            // Isolated guest only: the unbound test endpoint has no driver.
            // Exercise an actual kernel domain-type change without hotplug.
            bool changed=false;
            for(const auto& group:snapshot.groups) {
                const std::string root="/sys/kernel/iommu_groups/"+group.name;
                if(access((root+"/devices/0000:01:00.0").c_str(),F_OK))continue;
                int fd=open((root+"/type").c_str(),O_WRONLY|O_CLOEXEC);
                if(fd<0)return 11;
                const ssize_t n=write(fd,"identity",8);const int error=errno;close(fd);
                if(n!=8){std::printf("FAIL domain type write errno=%d\n",error);return 12;}
                changed=true;break;
            }
            if(!changed || rx_dma_preflight()!=rxplatform::iommu_passthrough)return 13;
            try {watch.check();return 14;}catch(const std::exception&) {
                if(watch.failure()!=rxplatform::DmaWatchFailure::policy_revoked)return 15;
            }
            std::puts("RESULT PASS live IOMMU domain downgrade rejected without hotplug");return 0;
        }
        std::printf("READY_HOTPLUG %s\n",argv[1]);
        for(unsigned i=0;i<15000;++i) {
            try { watch.check(); }
            catch(const std::exception&) {
                if(watch.failure()!=rxplatform::DmaWatchFailure::relevant_event) {
                    std::printf("FAIL unexpected=%s\n",rxplatform::dma_watch_failure_message(watch.failure()));return 6;
                }
                try { watch.check();return 7; }
                catch(const std::exception&) {
                    if(watch.failure()!=rxplatform::DmaWatchFailure::relevant_event)return 8;
                }
                std::puts("RESULT PASS authenticated PCI event observed and failure latched");return 0;
            }
            usleep(1000);
        }
        std::puts("FAIL hotplug deadline expired");return 9;
    } catch(const std::exception& e) { std::printf("FAIL setup=%s\n",e.what());return 10; }
}
