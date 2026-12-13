#include "wide_state.hpp"
#include "argon2id_hash.hpp"
#include "randomx.h"
#include "blake2/blake2.h"
#include <algorithm>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <vector>

namespace rxwide {
static void wipe(void* p,size_t n){rx_secure_wipe(p,n);}
template<size_t N> struct Secret {
    rxsecure::Array<uint8_t,N> value{};
    ~Secret(){wipe(value.data(),value.size());}
};
struct SecretBytes {
    rxsecure::Bytes value;
    ~SecretBytes(){wipe(value.data(),value.size());}
};
static void le(rxsecure::Bytes& out,uint64_t v,unsigned n){
    for(unsigned i=0;i<n;++i)out.push_back(uint8_t(v>>(8*i)));
}
static void append(rxsecure::Bytes& out,const void* data,size_t n){
    if(n){const auto* p=static_cast<const uint8_t*>(data);out.insert(out.end(),p,p+n);}
}
// Fixed-length halves plus an explicitly sized context make serialization
// unambiguous; no host-native integers enter the cryptographic transcript.
static void prefix(SecretBytes& out,uint32_t round,const void* context,size_t size){
    out.value.reserve(12+size+HALF_BYTES);
    le(out.value,round,4);le(out.value,uint64_t(size),8);append(out.value,context,size);
}
template<class F> static State permute(const State& input,bool inverse,F mask){
    Secret<HALF_BYTES> left,right,next,f;
    std::copy_n(input.begin(),HALF_BYTES,left.value.begin());
    std::copy_n(input.begin()+HALF_BYTES,HALF_BYTES,right.value.begin());
    for(unsigned step=0;step<ROUNDS;++step){
        const unsigned round=inverse?ROUNDS-1-step:step;
        if(!inverse){
            mask(round,right.value.data(),f.value.data());
            for(size_t i=0;i<HALF_BYTES;++i)next.value[i]=left.value[i]^f.value[i];
            left.value=right.value;right.value=next.value;
        }else{
            mask(round,left.value.data(),f.value.data());
            for(size_t i=0;i<HALF_BYTES;++i)next.value[i]=right.value[i]^f.value[i];
            right.value=left.value;left.value=next.value;
        }
    }
    State out;
    std::copy(left.value.begin(),left.value.end(),out.begin());
    std::copy(right.value.begin(),right.value.end(),out.begin()+HALF_BYTES);
    return out;
}
State argon(const State& input,const char* domain,const void* context,size_t size,
            bool inverse,uint32_t memory,uint32_t passes,uint32_t lanes){
    if((!context&&size)||!domain||std::strlen(domain)<8||size>UINT32_MAX-HALF_BYTES-12)
        throw std::invalid_argument("Contexto de estado Argon2id invalido");
    return permute(input,inverse,[&](unsigned round,const uint8_t* right,uint8_t* out){
        SecretBytes bytes;prefix(bytes,round,context,size);append(bytes.value,right,HALF_BYTES);
        rxargon::derive(bytes.value.data(),bytes.value.size(),reinterpret_cast<const uint8_t*>(domain),
                        std::strlen(domain),out,HALF_BYTES,memory,passes,lanes);
    });
}
State argon_v16(const State& input,const uint8_t* salt,size_t salt_size,const void* context,size_t size,
                bool inverse,uint32_t memory,uint32_t passes,uint32_t lanes){
    if((!context&&size)||!salt||salt_size<32||salt_size>UINT32_MAX||size>UINT32_MAX-HALF_BYTES-12)
        throw std::invalid_argument("Contexto de estado Argon2id v16 invalido");
    return permute(input,inverse,[&](unsigned round,const uint8_t* right,uint8_t* out){
        SecretBytes info,bytes;
        const char label[]="RXC/ARGON/SALT/v16";
        append(info.value,label,sizeof(label));le(info.value,round,4);
        le(info.value,salt_size,8);append(info.value,salt,salt_size);
        Secret<64> round_salt,root;
        if(blake2b(round_salt.value.data(),64,info.value.data(),info.value.size(),nullptr,0))
            throw std::runtime_error("Falha de salt Argon2id v16");
        prefix(bytes,round,context,size);append(bytes.value,right,HALF_BYTES);
        rxargon::derive(bytes.value.data(),bytes.value.size(),round_salt.value.data(),64,
                       root.value.data(),64,memory,passes,lanes);
        const char expand[]="RXC/ARGON/ROUND-EXPAND/v16";
        SecretBytes seed;append(seed.value,expand,sizeof(expand));append(seed.value,root.value.data(),64);
        if(blake2b_long(out,HALF_BYTES,seed.value.data(),seed.value.size()))
            throw std::runtime_error("Falha de expansao Argon2id v16");
    });
}
State randomx(const State& input,const void* context,size_t size,bool portable,bool inverse){
    if((!context&&size)||size>UINT32_MAX-HALF_BYTES-32)
        throw std::invalid_argument("Contexto de estado RandomX invalido");
    return permute(input,inverse,[&](unsigned round,const uint8_t* right,uint8_t* out){
        auto flags=portable?RANDOMX_FLAG_DEFAULT:randomx_get_flags();
        flags=static_cast<randomx_flags>(flags&~RANDOMX_FLAG_V2);
        if(flags&RANDOMX_FLAG_JIT)flags=static_cast<randomx_flags>(flags|RANDOMX_FLAG_SECURE);
        using Cache=std::unique_ptr<randomx_cache,decltype(&randomx_release_cache)>;
        using VM=std::unique_ptr<randomx_vm,decltype(&randomx_destroy_vm)>;
        Cache cache(randomx_alloc_cache(flags),randomx_release_cache);
        if(!cache&&!portable){flags=RANDOMX_FLAG_DEFAULT;cache.reset(randomx_alloc_cache(flags));}
        if(!cache)throw std::runtime_error("Falha ao alocar cache RandomX de 256 MiB");
        // All 640 bytes of this half enter the cache; no K_RX=A_32 exists.
        randomx_init_cache(cache.get(),right,HALF_BYTES);
        VM vm(randomx_create_vm(flags,cache.get(),nullptr),randomx_destroy_vm);
        if(!vm&&flags!=RANDOMX_FLAG_DEFAULT)vm.reset(randomx_create_vm(RANDOMX_FLAG_DEFAULT,cache.get(),nullptr));
        if(!vm)throw std::runtime_error("Falha ao criar VM RandomX");
        SecretBytes bytes;
        const char domain[]="RXC/WIDE-RX/v15";
        append(bytes.value,domain,sizeof(domain)-1);prefix(bytes,round,context,size);
        // Finalizes directly to 640 bytes. No 32-byte digest is expanded here.
        randomx_calculate_mask(vm.get(),bytes.value.data(),bytes.value.size(),out);
    });
}
}
