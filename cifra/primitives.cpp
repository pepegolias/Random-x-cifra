// BLAKE2b initialization and RFC 9106 block operations. BSD-3-Clause.
#include "cifra.hpp"
#include "blake2/blake2.h"
#include "blake2/blamka-round-ref.h"
#include "argon2id_hash.hpp"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace cifra {
namespace {
struct Buffer {
    Bytes data;
    ~Buffer(){wipe(data.data(),data.size());}
};
void le32(Bytes& out,uint32_t v){
    for(unsigned i=0;i<4;++i)out.push_back(uint8_t(v>>(8*i)));
}
void field(Bytes& out,const uint8_t* p,size_t size){
    le32(out,uint32_t(size));
    if(size)out.insert(out.end(),p,p+size);
}
}

Bytes blake_long(const uint8_t* data,size_t size,size_t output_size){
    if((!data&&size)||!output_size||output_size>UINT32_MAX)
        throw std::invalid_argument("Comprimento BLAKE2b H' invalido");
    Bytes out(output_size);
    if(blake2b_long(out.data(),out.size(),data,size)!=0)
        throw std::runtime_error("Falha BLAKE2b H'");
    return out;
}

Block permute1024(const Block& input){
    uint64_t v[128];
    for(size_t i=0;i<128;++i)v[i]=load64(input.data()+8*i);
    // Eight rows of eight 16-byte registers, RFC 9106 section 3.5.
    for(size_t i=0;i<8;++i){
        auto* w=v+16*i;
        BLAKE2_ROUND_NOMSG(w[0],w[1],w[2],w[3],w[4],w[5],w[6],w[7],
                          w[8],w[9],w[10],w[11],w[12],w[13],w[14],w[15]);
    }
    for(size_t i=0;i<8;++i){
        const size_t j=2*i;
        BLAKE2_ROUND_NOMSG(v[j],v[j+1],v[j+16],v[j+17],v[j+32],v[j+33],v[j+48],v[j+49],
                          v[j+64],v[j+65],v[j+80],v[j+81],v[j+96],v[j+97],v[j+112],v[j+113]);
    }
    Block out;
    for(size_t i=0;i<128;++i)store64(out.data()+8*i,v[i]);
    wipe(v,sizeof(v));return out;
}

Block compress1024(const Block& x,const Block& y){
    Block r;
    for(size_t i=0;i<r.size();++i)r[i]=x[i]^y[i];
    Block z=permute1024(r);
    for(size_t i=0;i<z.size();++i)z[i]^=r[i];
    wipe(r.data(),r.size());return z;
}

Key initial_state(const SecretKey& key,const Salt& salt){
    if(key.size()!=1280)throw std::invalid_argument("Chave secreta deve ter 1280 bytes");
    // H0 transcript as in section 3.2, with K supplied in the password field.
    // This initializer uses the RFC components, not its full memory-hard loop.
    const char domain[]="RXC/ROOT/v15";
    Buffer transcript;transcript.data.reserve(64);
    for(uint32_t v:{rxargon::effective_lanes(),uint32_t(key.size()),MEMORY_KIB,PASSES,0x13u,2u})le32(transcript.data,v);
    rxsecure::SplitBlake prehash;prehash.update(key,0,key.size());
    auto password_digest=prehash.finish();
    le32(transcript.data,uint32_t(password_digest.size()));
    rxsecure::SplitBlake hash;
    hash.update(transcript.data.data(),transcript.data.size());
    hash.update(password_digest.data(),password_digest.size());
    transcript.data.clear();
    field(transcript.data,salt.data(),salt.size());
    const auto* bound=rxargon::binding();
    le32(transcript.data,bound?36:0);
    hash.update(transcript.data.data(),transcript.data.size());transcript.data.clear();
    if(bound){hash.update(bound->pepper,0,32);le32(transcript.data,0);}
    le32(transcript.data,uint32_t(sizeof(domain)-1+(bound?bound->header_size:0)));
    transcript.data.insert(transcript.data.end(),domain,domain+sizeof(domain)-1);
    if(bound)transcript.data.insert(transcript.data.end(),bound->header,bound->header+bound->header_size);
    hash.update(transcript.data.data(),transcript.data.size());
    Buffer seed;seed.data=hash.finish();
    seed.data.resize(72,0); // H0 || LE32(block index) || LE32(lane=0).
    Block first{},second{};
    Buffer expanded;expanded.data=blake_long(seed.data.data(),seed.data.size(),first.size());
    std::copy(expanded.data.begin(),expanded.data.end(),first.begin());
    wipe(expanded.data.data(),expanded.data.size());seed.data[64]=1;
    expanded.data=blake_long(seed.data.data(),seed.data.size(),second.size());
    std::copy(expanded.data.begin(),expanded.data.end(),second.begin());
    // Immediately after the BLAKE2b/H' initial blocks: R = first XOR second.
    // Retain RFC P and its feed-forward XOR; do not replace P with Feistel.
    Block mixed=compress1024(first,second);
    wipe(first.data(),first.size());wipe(second.data(),second.size());
    wipe(expanded.data.data(),expanded.data.size());
    expanded.data=blake_long(mixed.data(),mixed.size(),key.size());
    wipe(mixed.data(),mixed.size());
    Key root;std::copy(expanded.data.begin(),expanded.data.end(),root.begin());return root;
}
Key initial_state_v18(const SecretKey& key,const Salt& salt,const rxsecure::WideNonce& nonce){
    // Preserve the existing salt/pepper/header-bound initialization as
    // context, not as the sole secret input. Each branch rereads all of K.
    const Key legacy=initial_state(key,salt);
    auto shared=rxsecure::derive_wide_v18(rxsecure::WideRole::root,key,nonce,legacy.data(),legacy.size());
    Key root;
    const Key zero;
    shared.xor_into(root.data(),zero.data(),0,root.size());
    return root;
}
}
