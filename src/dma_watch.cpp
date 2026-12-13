#include "power_cancel.hpp"
/* New reconstruction from the authorized contract; not historical bytes. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "dma_watch.hpp"
#include "platform_dma.hpp"
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <linux/netlink.h>
#include <unistd.h>

namespace rxplatform {
namespace {
struct Span { const char* p; std::size_t n; };
bool equal(Span a, Span b) noexcept {
    return a.n == b.n && std::memcmp(a.p,b.p,a.n) == 0;
}
bool text_is(Span a, const char* b) noexcept {
    return equal(a,Span{b,std::strlen(b)});
}
bool prefix_path(Span path, const char* prefix) noexcept {
    const std::size_t n=std::strlen(prefix);
    return path.n>=n && std::memcmp(path.p,prefix,n)==0 &&
           (path.n==n || path.p[n]=='/');
}
bool alpha(char c) noexcept {
    return (c>='a' && c<='z') || (c>='A' && c<='Z');
}
bool digit(char c) noexcept { return c>='0' && c<='9'; }
bool hex(char c) noexcept {
    return digit(c) || (c>='a' && c<='f') || (c>='A' && c<='F');
}
bool valid_key(Span s) noexcept {
    if(!s.n || !(alpha(s.p[0]) || s.p[0]=='_')) return false;
    for(std::size_t i=1;i<s.n;++i)
        if(!(alpha(s.p[i]) || digit(s.p[i]) || s.p[i]=='_')) return false;
    return true;
}
bool valid_action(Span s) noexcept {
    if(!s.n || !(s.p[0]>='a' && s.p[0]<='z')) return false;
    for(std::size_t i=1;i<s.n;++i)
        if(!((s.p[i]>='a' && s.p[i]<='z') || digit(s.p[i]) ||
             s.p[i]=='_' || s.p[i]=='-')) return false;
    return true;
}
bool valid_subsystem(Span s) noexcept {
    if(!s.n || text_is(s,".") || text_is(s,"..")) return false;
    for(std::size_t i=0;i<s.n;++i)
        if(!(alpha(s.p[i]) || digit(s.p[i]) || s.p[i]=='_' ||
             s.p[i]=='-' || s.p[i]=='.')) return false;
    return true;
}
bool valid_path(Span s) noexcept {
    if(s.n<2 || s.p[0]!='/' || s.p[s.n-1]=='/') return false;
    std::size_t start=1;
    for(std::size_t i=1;i<=s.n;++i) {
        if(i==s.n || s.p[i]=='/') {
            Span component{s.p+start,i-start};
            if(!component.n || text_is(component,".") || text_is(component,"..")) return false;
            start=i+1;
        }
    }
    return true;
}
bool valid_sequence(Span s) noexcept {
    if(!s.n) return false;
    std::uint64_t value=0;
    for(std::size_t i=0;i<s.n;++i) {
        if(!digit(s.p[i])) return false;
        const unsigned d=static_cast<unsigned>(s.p[i]-'0');
        if(value>(UINT64_MAX-d)/10) return false;
        value=value*10+d;
    }
    return value!=0;
}
bool pci_root(Span component) noexcept {
    if(text_is(component,"pci")) return true;
    if(component.n<10 || component.n>14 || std::memcmp(component.p,"pci",3)!=0) return false;
    const std::size_t colon=component.n-3;
    if(component.p[colon]!=':') return false;
    for(std::size_t i=3;i<component.n;++i)
        if(i!=colon && !hex(component.p[i])) return false;
    return true;
}
bool relevant_path(Span path) noexcept {
    if(prefix_path(path,"/bus/pci") || prefix_path(path,"/bus/thunderbolt") ||
       prefix_path(path,"/bus/iommu") || prefix_path(path,"/devices/virtual/iommu") ||
       prefix_path(path,"/devices/virtual/iommu_groups")) return true;
    /* PCI host bridges are nested under platform/ACPI on several Linux
     * architectures. Descendants can report net/block/USB instead of PCI.
     * Match complete components at any depth, never arbitrary prefixes. */
    std::size_t start=1;
    for(std::size_t i=1;i<=path.n;++i) {
        if(i==path.n || path.p[i]=='/') {
            const Span part{path.p+start,i-start};
            if(text_is(part,"thunderbolt") ||
               (prefix_path(path,"/devices") && pci_root(part))) return true;
            start=i+1;
        }
    }
    return false;
}
bool kernel_credentials(const msghdr& message, const unsigned char* control,
                        std::size_t capacity) noexcept {
    if(message.msg_controllen>capacity) return false;
    std::size_t offset=0;
    unsigned credentials=0;
    while(offset<message.msg_controllen) {
        const std::size_t remaining=message.msg_controllen-offset;
        if(remaining<sizeof(cmsghdr)) return false;
        cmsghdr header;
        std::memcpy(&header,control+offset,sizeof(header));
        if(header.cmsg_len<CMSG_LEN(0) || header.cmsg_len>remaining) return false;
        if(header.cmsg_level==SOL_SOCKET && header.cmsg_type==SCM_CREDENTIALS) {
            if(++credentials!=1 || header.cmsg_len!=CMSG_LEN(sizeof(ucred))) return false;
            ucred credential;
            std::memcpy(&credential,control+offset+CMSG_LEN(0),sizeof(credential));
            if(credential.pid!=0 || credential.uid!=0 || credential.gid!=0) return false;
        }
        const std::size_t step=CMSG_ALIGN(header.cmsg_len);
        if(step<=remaining) offset+=step;
        else if(header.cmsg_len==remaining) offset=message.msg_controllen;
        else return false;
    }
    return credentials==1;
}
}

DmaEvent classify_dma_uevent(const char* data, std::size_t size) noexcept {
    if(!data || !size || size>8192 || data[size-1]!='\0') return DmaEvent::invalid;
    Span action{nullptr,0}, path{nullptr,0}, subsystem{nullptr,0};
    Span header_action{nullptr,0}, header_path{nullptr,0};
    bool sequence_seen=false;
    std::size_t offset=0, fields=0;
    while(offset<size) {
        if(++fields>128) return DmaEvent::invalid;
        const std::size_t start=offset;
        while(offset<size && data[offset]!='\0') {
            const unsigned char c=static_cast<unsigned char>(data[offset]);
            if(c<32 || c==127) return DmaEvent::invalid;
            ++offset;
        }
        if(offset==size || offset==start) return DmaEvent::invalid;
        Span field{data+start,offset-start};
        ++offset;
        if(fields==1) {
            std::size_t at=0;
            while(at<field.n && field.p[at]!='@') ++at;
            if(at==field.n) return DmaEvent::invalid;
            header_action=Span{field.p,at};
            header_path=Span{field.p+at+1,field.n-at-1};
            if(!valid_action(header_action) || !valid_path(header_path)) return DmaEvent::invalid;
            continue;
        }
        std::size_t separator=0;
        while(separator<field.n && field.p[separator]!='=') ++separator;
        if(separator==field.n) return DmaEvent::invalid;
        Span key{field.p,separator}, value{field.p+separator+1,field.n-separator-1};
        if(!valid_key(key)) return DmaEvent::invalid;
        if(text_is(key,"ACTION")) {
            if(action.p || !value.n) return DmaEvent::invalid;
            action=value;
        } else if(text_is(key,"DEVPATH")) {
            if(path.p || !value.n) return DmaEvent::invalid;
            path=value;
        } else if(text_is(key,"SUBSYSTEM")) {
            if(subsystem.p || !valid_subsystem(value)) return DmaEvent::invalid;
            subsystem=value;
        } else if(text_is(key,"SEQNUM")) {
            if(sequence_seen || !valid_sequence(value)) return DmaEvent::invalid;
            sequence_seen=true;
        }
    }
    if(!action.p || !path.p || !subsystem.p || !equal(action,header_action) ||
       !equal(path,header_path)) return DmaEvent::invalid;
    if(text_is(subsystem,"pci") || text_is(subsystem,"thunderbolt") ||
       text_is(subsystem,"iommu") || text_is(subsystem,"iommu_group") || relevant_path(path))
        return DmaEvent::relevant;
    return DmaEvent::irrelevant;
}

const char* dma_watch_failure_message(DmaWatchFailure failure) noexcept {
    switch(failure) {
    case DmaWatchFailure::none: return "DMA watch: no failure";
    case DmaWatchFailure::setup: return "DMA watch: setup failed";
    case DmaWatchFailure::receive: return "DMA watch: receive failed or event lost";
    case DmaWatchFailure::authentication: return "DMA watch: kernel origin not authenticated";
    case DmaWatchFailure::invalid_event: return "DMA watch: malformed event";
    case DmaWatchFailure::relevant_event: return "DMA watch: relevant device event observed";
    case DmaWatchFailure::drain_limit: return "DMA watch: drain limit exhausted";
    case DmaWatchFailure::policy_revoked: return "DMA watch: IOMMU/Thunderbolt policy no longer verified";
    }
    return "DMA watch: invalid failure state";
}
DmaWatch::DmaWatch() : fd_(-1), failure_(DmaWatchFailure::none) {
    const int descriptor=::socket(AF_NETLINK,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,
                                  NETLINK_KOBJECT_UEVENT);
    if(descriptor<0) fail(DmaWatchFailure::setup);
    const int pass_credentials=1;
    sockaddr_nl address{};
    address.nl_family=AF_NETLINK;
    address.nl_pid=0;
    address.nl_groups=1;
    if(::setsockopt(descriptor,SOL_SOCKET,SO_PASSCRED,&pass_credentials,sizeof(pass_credentials))!=0 ||
       ::bind(descriptor,reinterpret_cast<const sockaddr*>(&address),sizeof(address))!=0) {
        ::close(descriptor);
        fail(DmaWatchFailure::setup);
    }
    fd_=descriptor;
}
DmaWatch::~DmaWatch() noexcept { if(fd_>=0) ::close(fd_); }
[[noreturn]] void DmaWatch::fail(DmaWatchFailure failure) {
    if(failure_==DmaWatchFailure::none) failure_=failure;
    throw std::runtime_error(dma_watch_failure_message(failure_));
}
void DmaWatch::check() {
    cifra::power::check();
    if(failure_!=DmaWatchFailure::none) fail(failure_);
    drain();
    // Changing a sysfs security/domain attribute need not generate a uevent.
    // A previously admitted policy must never substitute for a fresh check.
    if(rx_dma_preflight()!=dma_ok) fail(DmaWatchFailure::policy_revoked);
    drain();
}
void DmaWatch::drain() {
    for(unsigned attempt=0;attempt<4096;++attempt) {
        char payload[8192];
        union Control {
            cmsghdr alignment;
            unsigned char bytes[2*CMSG_SPACE(sizeof(ucred))];
        } control{};
        sockaddr_nl sender{};
        iovec vector{payload,sizeof(payload)};
        msghdr message{};
        message.msg_name=&sender;
        message.msg_namelen=sizeof(sender);
        message.msg_iov=&vector;
        message.msg_iovlen=1;
        message.msg_control=control.bytes;
        message.msg_controllen=sizeof(control.bytes);
        const ssize_t count=::recvmsg(fd_,&message,MSG_DONTWAIT);
        if(count<0) {
            const int error=errno;
            if(error==EINTR) continue;
            if(error==EAGAIN || error==EWOULDBLOCK) return;
            fail(DmaWatchFailure::receive);
        }
        if(count==0 || static_cast<std::size_t>(count)>sizeof(payload) ||
           (message.msg_flags&(MSG_TRUNC|MSG_CTRUNC))) fail(DmaWatchFailure::receive);
        if(message.msg_namelen!=sizeof(sender) || sender.nl_family!=AF_NETLINK || sender.nl_pid!=0 ||
           !kernel_credentials(message,control.bytes,sizeof(control.bytes)))
            fail(DmaWatchFailure::authentication);
        const DmaEvent event=classify_dma_uevent(payload,static_cast<std::size_t>(count));
        if(event==DmaEvent::invalid) fail(DmaWatchFailure::invalid_event);
        if(event==DmaEvent::relevant) fail(DmaWatchFailure::relevant_event);
    }
    fail(DmaWatchFailure::drain_limit);
}
}
