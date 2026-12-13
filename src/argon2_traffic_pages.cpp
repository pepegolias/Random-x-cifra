#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "argon2_traffic_pages.hpp"
#include "secure_memory.h"
#include <stdexcept>
#include <sys/mman.h>
#include <unistd.h>

namespace rxargon {
namespace {
constexpr size_t Page=4096,Slots=256,Arena=Page*Slots;
struct Mapping {
    void* p;
    size_t n;
    ~Mapping(){if(p!=MAP_FAILED)(void)::munmap(p,n);}
    void* release(){void* old=p;p=MAP_FAILED;return old;}
};
}
TrafficPages::~TrafficPages(){if(arena_)(void)::munmap(arena_,Arena);}
void TrafficPages::refresh(unsigned lanes){
    if(!lanes||lanes>64||::sysconf(_SC_PAGESIZE)!=long(Page))
        throw std::invalid_argument("Geometria das paginas de cobertura invalida");
    Mapping next{::mmap(nullptr,Arena,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),Arena};
    if(next.p==MAP_FAILED)throw std::runtime_error("Arena de cobertura indisponivel");
    std::array<uint64_t*,128> fresh{};
    uint32_t seed=0;rx_secure_random(&seed,sizeof(seed));
    const unsigned first=seed&255,step=((seed>>8)&255)|1;
    for(unsigned i=0;i<2*lanes;++i){
        // Keep the old generation resident until all fresh pages are
        // committed. Only these public pages ever go through mremap.
        Mapping src{::mmap(nullptr,Page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),Page};
        if(src.p==MAP_FAILED||rx_secure_protect(src.p,Page)||
           ::madvise(src.p,Page,MADV_DONTFORK)||rx_require_unmergeable(src.p,Page))
            throw std::runtime_error("Paginas de cobertura sem protecao");
        *static_cast<volatile uint64_t*>(src.p)=uint64_t(seed)^i; // fault a fresh writable frame
        auto* slot=static_cast<char*>(next.p)+Page*((first+i*step)&255);
        void* moved=::mremap(src.p,Page,Page,MREMAP_MAYMOVE|MREMAP_FIXED,slot);
        if(moved==MAP_FAILED)throw std::runtime_error("mremap de cobertura falhou");
        src.release();
        if(moved!=slot){
            (void)::munmap(moved,Page);
            throw std::runtime_error("mremap fora da arena reservada");
        }
        fresh[i]=static_cast<uint64_t*>(moved);
    }
    void* previous=arena_;
    if(previous&&::munmap(previous,Arena))
        throw std::runtime_error("Falha ao descartar arena antiga de cobertura");
    arena_=next.release();pages_=fresh;
}
}
