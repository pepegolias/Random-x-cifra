// New tests for a partial #38.R4 reconstruction, not recovered historic bytes.
// Only this executable wraps socket/setsockopt/bind/recvmsg/close. Fixtures do
// not alter devices, DMA policy, memory protection or kernel hardware state.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "dma_watch.hpp"
#include "platform_dma.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <deque>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <unistd.h>

using rxplatform::DmaEvent;
using rxplatform::DmaWatch;
using Failure=rxplatform::DmaWatchFailure;
extern "C" {
int __real_rx_dma_preflight(void);
int __real_socket(int,int,int);
int __real_setsockopt(int,int,int,const void*,socklen_t);
int __real_bind(int,const struct sockaddr*,socklen_t);
ssize_t __real_recvmsg(int,struct msghdr*,int);
int __real_close(int);
}

namespace {
unsigned checks=0, socket_calls=0, option_calls=0, bind_calls=0, recv_calls=0, close_calls=0;
bool real_mode=false, passcred=false, invalid_call=false;
int socket_type=0, policy_status=0;
unsigned policy_calls=0;
bool event_during_scan=false;
const int fixture_fd=79;
enum class Setup { good, socket_error, option_error, bind_error };
enum class Stream { queued, interrupted_forever, irrelevant_forever };
enum class Cred { good, absent, bad_pid, bad_uid, bad_gid, duplicate, short_record, long_record, wrong_type };
Setup setup=Setup::good;
Stream stream=Stream::queued;
struct Frame {
    std::vector<char> bytes;
    int error=0, flags=0;
    unsigned short family=AF_NETLINK;
    uint32_t peer_pid=0;
    bool short_peer=false;
    Cred cred=Cred::good;
};
std::deque<Frame> frames;

void require(bool ok,const char* label) {
    ++checks;
    if(!ok)throw std::runtime_error(label);
}
std::vector<char> fields(const std::vector<std::string>& values) {
    std::vector<char> bytes;
    for(const auto& value:values){bytes.insert(bytes.end(),value.begin(),value.end());bytes.push_back('\0');}
    return bytes;
}
std::vector<std::string> basic(const std::string& path="/devices/virtual/net/eth0",const std::string& subsystem="net") {
    return {"add@"+path,"ACTION=add","DEVPATH="+path,"SUBSYSTEM="+subsystem,"SEQNUM=1"};
}
Frame frame(const std::string& path="/devices/virtual/net/eth0",const std::string& subsystem="net") {
    Frame result;result.bytes=fields(basic(path,subsystem));return result;
}
void reset() {
    socket_calls=option_calls=bind_calls=recv_calls=close_calls=0;
    passcred=invalid_call=false;socket_type=0;policy_status=0;policy_calls=0;event_during_scan=false;setup=Setup::good;stream=Stream::queued;frames.clear();
}
void parse(const std::vector<std::string>& data,DmaEvent expected,const char* label) {
    auto bytes=fields(data);
    require(rxplatform::classify_dma_uevent(bytes.data(),bytes.size())==expected,label);
}
bool throws_check(DmaWatch& watch) {
    try {watch.check();}catch(const std::runtime_error&){return true;}
    return false;
}
void parser_cases() {
    parse(basic(),DmaEvent::irrelevant,"valid net event outside DMA paths");
    parse(basic("/devices/virtual/block/loop0","block"),DmaEvent::irrelevant,"valid virtual block event");
    for(const char* subsystem:{"pci","thunderbolt","iommu","iommu_group"})
        parse(basic("/devices/example",subsystem),DmaEvent::relevant,"relevant subsystem exact match");
    for(const char* path:{"/bus/pci","/bus/pci/devices/0","/bus/thunderbolt/devices/0","/bus/iommu/0",
                         "/devices/virtual/iommu","/devices/virtual/iommu_groups/1",
                         "/devices/pci","/devices/pci0000:00/0000:00:01.0/net/eth0",
                         "/devices/pci00000000:00/device","/devices/platform/thunderbolt/child",
                         "/devices/platform/4010000000.pcie/pci0000:40/0000:40:00.0/net/eth0",
                         "/devices/platform/ACPI0016:00/pci00000001:00/0001:00:01.0/block/vda"})
        parse(basic(path),DmaEvent::relevant,"relevant path including non-DMA child subsystem");
    for(const char* path:{"/bus/pcix/device","/bus/thunderboltx/device","/bus/iommux/device",
                         "/devices/virtual/iommu_groupsx/1","/devices/pciecho/child",
                         "/devices/pci0000:000/child","/devices/platform/thunderboltx/child",
                         "/devices/platform/pciecho/child",
                         "/devices/platform/pci0000:000/child",
                         "/not-devices/platform/pci0000:00/child"})
        parse(basic(path),DmaEvent::irrelevant,"bounded prefix rejects sibling");
    parse(basic("/devices/example","pcix"),DmaEvent::irrelevant,"subsystem prefix is not enough");
    require(rxplatform::classify_dma_uevent(nullptr,0)==DmaEvent::invalid,"null empty input rejected");
    require(rxplatform::classify_dma_uevent(nullptr,7)==DmaEvent::invalid,"null nonempty input rejected");
    auto wire=fields(basic());
    require(rxplatform::classify_dma_uevent(wire.data(),0)==DmaEvent::invalid,"zero length rejected");
    require(rxplatform::classify_dma_uevent(wire.data(),wire.size()-1)==DmaEvent::invalid,"missing terminal NUL rejected");
    wire.push_back('\0');
    require(rxplatform::classify_dma_uevent(wire.data(),wire.size())==DmaEvent::invalid,"empty trailing field rejected");
    for(unsigned index=0;index<4;++index) {
        auto values=basic();values.erase(values.begin()+index);
        parse(values,DmaEvent::invalid,"missing header or identity field rejected");
    }
    for(unsigned index=1;index<5;++index) {
        auto values=basic();values.push_back(values[index]);
        parse(values,DmaEvent::invalid,"duplicate critical field rejected");
    }
    auto values=basic();values[1]="ACTION=remove";
    parse(values,DmaEvent::invalid,"ACTION and header mismatch rejected");
    values=basic();values[2]="DEVPATH=/devices/virtual/net/eth1";
    parse(values,DmaEvent::invalid,"DEVPATH and header mismatch rejected");
    for(const char* header:{"add/devices/x","@/devices/x","add@relative","add@"}) {
        values=basic();values[0]=header;parse(values,DmaEvent::invalid,"malformed header rejected");
    }
    for(const char* extra:{"BROKEN","=value","BAD\nKEY=value","KEY=bad\tvalue"}) {
        values=basic();values.push_back(extra);parse(values,DmaEvent::invalid,"malformed or controlled field rejected");
    }
    values=basic();values.push_back(std::string("KEY=bad")+char(127));
    parse(values,DmaEvent::invalid,"DEL control rejected");
    for(const char* value:{"ACTION=","DEVPATH=","SUBSYSTEM="}) {
        values=basic();const unsigned index=value[0]=='A'?1U:value[0]=='D'?2U:3U;
        values[index]=value;parse(values,DmaEvent::invalid,"empty critical value rejected");
    }
    for(const char* sequence:{"","0","-1","+1","12x","18446744073709551616"}) {
        values=basic();values[4]=std::string("SEQNUM=")+sequence;
        parse(values,DmaEvent::invalid,"invalid decimal sequence rejected");
    }
    values=basic();values[4]="SEQNUM=18446744073709551615";
    parse(values,DmaEvent::irrelevant,"uint64 max sequence accepted without overflow");
    for(const char* path:{"/devices/./net/eth0","/devices/../net/eth0"})
        parse(basic(path),DmaEvent::invalid,"dot path segments rejected");
    values=basic();
    for(unsigned i=0;i<123;++i)values.push_back("EXTRA"+std::to_string(i)+"=x");
    parse(values,DmaEvent::irrelevant,"128 total fields accepted");
    values.push_back("OVER=x");parse(values,DmaEvent::invalid,"129 total fields rejected");
    values=basic();values.push_back("PAD=");wire=fields(values);
    wire.insert(wire.end()-1,8192-wire.size(),'x');
    require(rxplatform::classify_dma_uevent(wire.data(),wire.size())==DmaEvent::irrelevant,"8192-byte valid frame accepted");
    wire.insert(wire.end()-1,'x');
    require(rxplatform::classify_dma_uevent(wire.data(),wire.size())==DmaEvent::invalid,"oversized frame rejected");
}

void failed_frame(Frame event,Failure expected,const char* label,bool accept_truncation=false) {
    reset();frames.push_back(event);
    {
        DmaWatch watch;
        require(throws_check(watch),label);
        require(watch.failure()==expected || (accept_truncation && watch.failure()==Failure::receive),
                "specific failure classification");
        const unsigned received=recv_calls;
        require(throws_check(watch),"failure remains sticky");
        require(recv_calls==received,"sticky failure never receives again");
    }
    require(close_calls==1,"failed watcher closes exactly once");
    require(!invalid_call,"fixture observed valid socket API arguments");
}
void monitor_cases() {
    for(Setup fault:{Setup::socket_error,Setup::option_error,Setup::bind_error}) {
        reset();setup=fault;bool threw=false;
        try {DmaWatch watch;}catch(const std::runtime_error&){threw=true;}
        require(threw,"setup failure throws");
        require(close_calls==(fault==Setup::socket_error?0U:1U),"setup failure closes acquired descriptor exactly once");
    }
    reset();
    {
        DmaWatch watch;
        require(socket_calls==1 && bind_calls==1 && passcred,"authenticated socket setup completed");
        require(recv_calls==0,"constructor performs setup only");
        require(watch.failure()==Failure::none,"fresh watcher has no failure");
        watch.check();require(recv_calls==2 && policy_calls==1 && watch.failure()==Failure::none,"policy scan bracketed by empty drains");
        frames.push_back(frame());frames.push_back(frame("/devices/virtual/block/loop0","block"));
        const unsigned before=recv_calls;watch.check();
        require(recv_calls==before+4 && policy_calls==2 && watch.failure()==Failure::none,"irrelevant frames followed by EAGAIN succeed");
        require(close_calls==0,"active watcher owns descriptor");
    }
    require(close_calls==1 && !invalid_call,"normal destruction closes exactly once");
    for(int error:{ENOBUFS,EIO,EBADF}) {
        Frame event;event.error=error;failed_frame(event,Failure::receive,"receive error fails closed");
    }
    failed_frame(Frame{},Failure::receive,"zero read fails closed");
    for(int flags:{MSG_TRUNC,MSG_CTRUNC}) {
        Frame event=frame();event.flags=flags;failed_frame(event,Failure::receive,"truncation fails closed");
    }
    for(Cred cred:{Cred::absent,Cred::bad_pid,Cred::bad_uid,Cred::bad_gid,Cred::short_record,Cred::long_record,Cred::wrong_type}) {
        Frame event=frame();event.cred=cred;failed_frame(event,Failure::authentication,"invalid credentials rejected");
    }
    {Frame event=frame();event.cred=Cred::duplicate;failed_frame(event,Failure::authentication,"duplicate credentials rejected",true);}
    {Frame event=frame();event.family=AF_UNIX;failed_frame(event,Failure::authentication,"wrong netlink peer family rejected");}
    {Frame event=frame();event.peer_pid=123;failed_frame(event,Failure::authentication,"non-kernel netlink peer rejected");}
    {Frame event=frame();event.short_peer=true;failed_frame(event,Failure::authentication,"short netlink address rejected");}
    {Frame event=frame();event.bytes.pop_back();failed_frame(event,Failure::invalid_event,"malformed event fails closed");}
    failed_frame(frame("/devices/pci0000:00/child","net"),Failure::relevant_event,"relevant hardware event fails closed");
    for(Stream mode:{Stream::interrupted_forever,Stream::irrelevant_forever}) {
        reset();stream=mode;
        {DmaWatch watch;require(throws_check(watch),"unbounded stream rejected at budget");
         require(watch.failure()==Failure::drain_limit && recv_calls==4096,"4096 calls bound includes EINTR");
         require(throws_check(watch) && recv_calls==4096,"drain-limit failure is sticky");}
        require(close_calls==1,"drain-limit watcher closes once");
    }
    reset();Frame interrupted;interrupted.error=EINTR;frames.push_back(interrupted);frames.push_back(frame());
    {DmaWatch watch;watch.check();require(recv_calls==4 && watch.failure()==Failure::none,"bounded EINTR retries then drains");}
    require(close_calls==1,"retry watcher closes once");
    for(int status:{rxplatform::iommu_unreadable,rxplatform::iommu_empty,
                   rxplatform::iommu_invalid,rxplatform::iommu_type_unverified,
                   rxplatform::iommu_passthrough,rxplatform::thunderbolt_unreadable,
                   rxplatform::thunderbolt_invalid,rxplatform::thunderbolt_insecure,
                   rxplatform::observation_failure}) {
        reset();DmaWatch watch;watch.check();policy_status=status;
        require(throws_check(watch),"policy downgrade without any uevent rejected");
        require(watch.failure()==Failure::policy_revoked,"policy failure classified");
        const auto calls=policy_calls, received=recv_calls;policy_status=0;
        require(throws_check(watch),"restored policy cannot clear prior failure");
        require(policy_calls==calls && recv_calls==received,"revocation remains latched");
    }
    reset();event_during_scan=true;
    {DmaWatch watch;require(throws_check(watch),"event arriving inside policy scan rejected");
     require(watch.failure()==Failure::relevant_event,"second drain catches scan race");}

}
}

extern "C" int __wrap_rx_dma_preflight(void) {
    if(real_mode)return __real_rx_dma_preflight();
    ++policy_calls;
    if(event_during_scan)frames.push_back(frame("/devices/platform/pcie/pci0000:00/net/eth0","net"));
    return policy_status;
}
extern "C" int __wrap_socket(int domain,int type,int protocol) {
    if(real_mode)return __real_socket(domain,type,protocol);
    ++socket_calls;socket_type=type;
    if(domain!=AF_NETLINK || protocol!=NETLINK_KOBJECT_UEVENT ||
       ((type&15)!=SOCK_DGRAM && (type&15)!=SOCK_RAW) || !(type&SOCK_CLOEXEC))invalid_call=true;
    if(setup==Setup::socket_error){errno=EPERM;return -1;}return fixture_fd;
}
extern "C" int __wrap_setsockopt(int fd,int level,int option,const void* data,socklen_t size) {
    if(real_mode)return __real_setsockopt(fd,level,option,data,size);
    ++option_calls;if(fd!=fixture_fd)invalid_call=true;
    if(level==SOL_SOCKET && option==SO_PASSCRED) {
        int enabled=0;if(data && size==sizeof(enabled))std::memcpy(&enabled,data,sizeof(enabled));
        passcred=enabled==1;if(!passcred)invalid_call=true;
    }
    if(setup==Setup::option_error){errno=EPERM;return -1;}return 0;
}
extern "C" int __wrap_bind(int fd,const struct sockaddr* address,socklen_t size) {
    if(real_mode)return __real_bind(fd,address,size);
    ++bind_calls;struct sockaddr_nl peer{};
    if(fd!=fixture_fd || !address || size!=sizeof(peer))invalid_call=true;
    else {std::memcpy(&peer,address,sizeof(peer));if(peer.nl_family!=AF_NETLINK || !(peer.nl_groups&1U))invalid_call=true;}
    if(setup==Setup::bind_error){errno=EACCES;return -1;}return 0;
}
extern "C" ssize_t __wrap_recvmsg(int fd,struct msghdr* message,int flags) {
    if(real_mode)return __real_recvmsg(fd,message,flags);
    ++recv_calls;
    if(fd!=fixture_fd || !message || (!((socket_type&SOCK_NONBLOCK) || (flags&MSG_DONTWAIT))))invalid_call=true;
    // Even a broken implementation must not hang this test indefinitely.
    if(recv_calls>4100){errno=EAGAIN;return -1;}
    Frame event;
    if(stream==Stream::interrupted_forever){errno=EINTR;return -1;}
    if(stream==Stream::irrelevant_forever)event=frame();
    else {if(frames.empty()){errno=EAGAIN;return -1;}event=frames.front();frames.pop_front();}
    if(event.error){errno=event.error;return -1;}
    if(!message || !message->msg_iov || message->msg_iovlen!=1){errno=EINVAL;invalid_call=true;return -1;}
    message->msg_flags=event.flags;
    const size_t copied=std::min(event.bytes.size(),message->msg_iov[0].iov_len);
    if(copied)std::memcpy(message->msg_iov[0].iov_base,event.bytes.data(),copied);
    if(copied!=event.bytes.size())message->msg_flags|=MSG_TRUNC;
    struct sockaddr_nl peer{};peer.nl_family=event.family;peer.nl_pid=event.peer_pid;
    if(message->msg_name && message->msg_namelen>=sizeof(peer))std::memcpy(message->msg_name,&peer,sizeof(peer));
    else invalid_call=true;
    message->msg_namelen=event.short_peer?sizeof(peer)-1:sizeof(peer);
    const size_t capacity=message->msg_controllen;
    const size_t stride=CMSG_SPACE(sizeof(struct ucred));
    const unsigned records=event.cred==Cred::absent?0U:event.cred==Cred::duplicate?2U:1U;
    if(capacity<records*stride)message->msg_flags|=MSG_CTRUNC;
    unsigned written=0;
    for(unsigned i=0;i<records && (i+1)*stride<=capacity && message->msg_control;++i) {
        char* block=static_cast<char*>(message->msg_control)+i*stride;
        std::memset(block,0,stride);struct cmsghdr header{};
        header.cmsg_level=SOL_SOCKET;header.cmsg_type=event.cred==Cred::wrong_type?SCM_RIGHTS:SCM_CREDENTIALS;
        header.cmsg_len=CMSG_LEN(sizeof(struct ucred));
        if(event.cred==Cred::short_record)--header.cmsg_len;
        if(event.cred==Cred::long_record)++header.cmsg_len;
        std::memcpy(block,&header,sizeof(header));
        struct ucred credential{};
        credential.pid=event.cred==Cred::bad_pid?3:0;
        credential.uid=event.cred==Cred::bad_uid?1:0;
        credential.gid=event.cred==Cred::bad_gid?1:0;
        std::memcpy(block+CMSG_LEN(0),&credential,sizeof(credential));++written;
    }
    message->msg_controllen=written*stride;
    return static_cast<ssize_t>(copied);
}
extern "C" int __wrap_close(int fd) {
    if(real_mode)return __real_close(fd);
    ++close_calls;if(fd!=fixture_fd)invalid_call=true;return 0;
}

int main(int argc,char** argv) {
    if(argc==2 && std::string(argv[1])=="--real-probe") {
        real_mode=true;
        try {DmaWatch watch;watch.check();
            std::cout<<"REAL_PROBE socket setup/drain succeeded; no actual hotplug or hardware protection evidence\n";return 0;
        }catch(const std::exception& error){
            std::cout<<"REAL_PROBE unavailable or failed closed: "<<error.what()<<"; no hotplug validation\n";return 77;
        }
    }
    if(argc!=1){std::cerr<<"usage: dma-watch-tests [--real-probe]\n";return 2;}
    try {parser_cases();monitor_cases();
        std::cout<<"PASS "<<checks<<" checks; synthetic netlink fixtures, no hardware certification\n";return 0;
    }catch(const std::exception& error){std::cerr<<"FAIL after "<<checks<<" checks: "<<error.what()<<'\n';return 1;}
}
