#include "argon2_worker_arena.hpp"
#include "direct_syscalls.h"
#include "secure_memory.h"
#include <new>
#include <stdexcept>
#include <sys/mman.h>
#include <type_traits>
#include <unistd.h>

namespace rxargon {
namespace {
constexpr size_t Page=4096,Span=3*Page;
static_assert(sizeof(argon2_instance_t)<=Page&&std::is_trivially_copyable<argon2_instance_t>::value,
              "immutable worker record must fit in one direct-mapped page");
}
WorkerArena::WorkerArena(const argon2_instance_t& input){
    if(::sysconf(_SC_PAGESIZE)!=long(Page))throw std::runtime_error("Pagina de metadados da KDF invalida");
    uint64_t bits=0;rx_secure_random(&bits,sizeof(bits));
    // A randomized low-canonical hint on x86-64. It is never MAP_FIXED:
    // the kernel is free to avoid an occupied address.
    const auto hint=uintptr_t(UINT64_C(0x10000000000))+uintptr_t((bits&((UINT64_C(1)<<31)-1))*Page);
    void* mapping=rx_direct_mmap(reinterpret_cast<void*>(hint),Span,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(mapping==MAP_FAILED)throw std::runtime_error("Arena de metadados da KDF indisponivel");
    void* middle=static_cast<uint8_t*>(mapping)+Page;
    if(rx_direct_mprotect(middle,Page,PROT_READ|PROT_WRITE)||rx_secure_protect(middle,Page)||
       rx_direct_madvise(middle,Page,MADV_DONTFORK)||rx_require_unmergeable(middle,Page)){
        if(rx_direct_munmap(mapping,Span))rx_security_fatal("Arena de metadados nao liberada");
        throw std::runtime_error("Protecao da arena de metadados da KDF falhou");
    }
    auto* view=::new(middle) argon2_instance_t(input);
    // The optimized C worker has no need for the caller-owned argument
    // record (which may contain password pointers) or any generic dispatch.
    view->context_ptr=nullptr;
    view->impl=nullptr;
    if(rx_direct_mprotect(middle,Page,PROT_READ)){
        rx_secure_wipe(middle,Page);
        if(rx_direct_munmap(mapping,Span))rx_security_fatal("Arena de metadados nao liberada");
        throw std::runtime_error("Arena da KDF nao ficou somente leitura");
    }
    mapping_=mapping;record_=view;
}
WorkerArena::~WorkerArena(){
    if(!mapping_)return;
    // Destruction happens after all workers have joined.
    if(rx_direct_mprotect(record_,Page,PROT_READ|PROT_WRITE))
        rx_security_fatal("Arena da KDF nao pode ser limpa");
    rx_secure_wipe(record_,Page);
    if(rx_direct_munmap(mapping_,Span))rx_security_fatal("Arena da KDF nao pode ser devolvida");
}
}
