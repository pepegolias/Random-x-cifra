#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "memory_pool.hpp"
#include "dma_watch.hpp"
#include <sys/socket.h>
#include <linux/netlink.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
namespace {
unsigned preflights, sockets, closes, receives, allocations;
int mode;
constexpr int descriptor=177;
}
extern "C" int __wrap_rx_dma_preflight(){++preflights;return 0;}
extern "C" void* __wrap_rx_secure_alloc(std::size_t){++allocations;std::abort();}
extern "C" int __wrap_socket(int domain,int type,int protocol){
    ++sockets;
    if(domain!=AF_NETLINK || protocol!=NETLINK_KOBJECT_UEVENT ||
       (type&(SOCK_NONBLOCK|SOCK_CLOEXEC))!=(SOCK_NONBLOCK|SOCK_CLOEXEC))std::abort();
    if(mode==0){errno=EPERM;return -1;}return descriptor;
}
extern "C" int __wrap_setsockopt(int fd,int level,int option,const void* value,socklen_t size){
    if(fd!=descriptor || level!=SOL_SOCKET || option!=SO_PASSCRED || size!=sizeof(int) || *static_cast<const int*>(value)!=1)std::abort();
    if(mode==1){errno=EPERM;return -1;}return 0;
}
extern "C" int __wrap_bind(int fd,const sockaddr* address,socklen_t size){
    const auto* n=reinterpret_cast<const sockaddr_nl*>(address);
    if(fd!=descriptor || size!=sizeof(*n) || n->nl_family!=AF_NETLINK || n->nl_pid || n->nl_groups!=1)std::abort();
    if(mode==2){errno=EADDRINUSE;return -1;}return 0;
}
extern "C" int __wrap_close(int fd){if(fd!=descriptor)std::abort();++closes;return 0;}
extern "C" ssize_t __wrap_recvmsg(int fd,msghdr* message,int flags){
    if(fd!=descriptor || !(flags&MSG_DONTWAIT))std::abort();++receives;
    if(mode==3){errno=ENOBUFS;return -1;}
    const char event[]="change@/devices/pci0000:00\0ACTION=change\0DEVPATH=/devices/pci0000:00\0SUBSYSTEM=pci\0";
    const size_t size=sizeof(event)-1;
    if(message->msg_iovlen!=1 || message->msg_iov[0].iov_len<size || message->msg_namelen<sizeof(sockaddr_nl) || message->msg_controllen<CMSG_SPACE(sizeof(ucred)))std::abort();
    sockaddr_nl peer{};peer.nl_family=AF_NETLINK;peer.nl_pid=mode==4?123:0;
    std::memcpy(message->msg_name,&peer,sizeof(peer));message->msg_namelen=sizeof(peer);
    std::memcpy(message->msg_iov[0].iov_base,event,size);
    std::memset(message->msg_control,0,message->msg_controllen);message->msg_controllen=CMSG_SPACE(sizeof(ucred));
    cmsghdr* control=CMSG_FIRSTHDR(message);control->cmsg_level=SOL_SOCKET;control->cmsg_type=SCM_CREDENTIALS;control->cmsg_len=CMSG_LEN(sizeof(ucred));
    const ucred credentials{0,0,0};std::memcpy(CMSG_DATA(control),&credentials,sizeof(credentials));message->msg_flags=0;
    return size;
}
int main(){
    unsigned passed=0;
    for(mode=0;mode<6;++mode){
        preflights=sockets=closes=receives=allocations=0;bool rejected=false;std::string error;
        try{rxargon::Operation operation;}catch(const std::runtime_error& e){rejected=true;error=e.what();}
        auto expected=mode<=2?rxplatform::DmaWatchFailure::setup:mode==3?rxplatform::DmaWatchFailure::receive:mode==4?rxplatform::DmaWatchFailure::authentication:rxplatform::DmaWatchFailure::relevant_event;
        if(!rejected || error!=rxplatform::dma_watch_failure_message(expected) || preflights!=1 || sockets!=1 || allocations || rxargon::Operation::current() || closes!=(mode==0?0U:1U) || receives!=(mode<=2?0U:1U)){
            std::fprintf(stderr,"FAIL admission case %d: %s; preflights=%u sockets=%u close=%u recv=%u allocations=%u\n",mode,error.c_str(),preflights,sockets,closes,receives,allocations);return 1;
        }
        ++passed;
    }
    std::printf("PASS %u monitor admission cases: rejection before queue/pool allocation; no production budget bypass\n",passed);return 0;
}

// CPU-only pool entry point shares this fixture's synthetic allocator.
extern "C" void* __wrap_rx_secure_alloc_secret(size_t n) { return __wrap_rx_secure_alloc(n); }
