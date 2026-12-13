// BSD-3-Clause; native RIFF/WAVE transport for RXCIFR15/16/17.
#include "wav_envelope.hpp"
#include "aead.hpp"
#include "argon2id_hash.hpp"
#include <array>
#include <cstring>
#include <stdexcept>
#include <unordered_map>
#include <utility>

namespace cifra { namespace wav {
namespace {
constexpr size_t block_size=512, riff_header=44, nonce_size=12, tag_size=16;
constexpr size_t prefix_size=nonce_size+4+tag_size;
constexpr size_t inner_overhead=HEADER_SIZE+32;
constexpr char domain[]="RXC/WAV/v2";

void checkpoint(const Check& check){if(check)check();}
[[noreturn]] void invalid(){throw std::runtime_error("Envelope WAV invalido");}
uint32_t le(const uint8_t* p,unsigned n){
    uint32_t v=0;for(unsigned i=0;i<n;++i)v|=uint32_t(p[i])<<(8*i);return v;
}
bool magic(const Bytes& b,size_t off,const char* value,size_t n){
    return off<=b.size()&&n<=b.size()-off&&!std::memcmp(b.data()+off,value,n);
}
bool archive(const Bytes& b){
    return b.size()>=inner_overhead && magic(b,0,"RXCIFR1",7) &&
           (b[7]=='5'||b[7]=='6'||b[7]=='7');
}
unsigned profile(const Bytes& b){
    if(b.size()<riff_header||b.size()>max_cover||!is_riff(b)||
       !magic(b,8,"WAVEfmt ",8)||!magic(b,36,"data",4)) invalid();
    const auto* p=b.data();
    const unsigned channels=le(p+22,2),frame=le(p+32,2);
    const uint64_t rate=le(p+24,4);
    if(le(p+4,4)!=b.size()-8||le(p+16,4)!=16||le(p+20,2)!=1||
       (channels!=1&&channels!=2)||frame!=2*channels||le(p+34,2)!=16||
       !rate||rate*frame!=le(p+28,4)||le(p+40,4)!=b.size()-riff_header||
       (b.size()-riff_header)%frame) invalid();
    return channels;
}
Bytes fingerprint(const Bytes& b,const Check& check){
    rxsecure::SplitBlake digest(32);
    digest.update(reinterpret_cast<const uint8_t*>(domain),sizeof(domain)-1);
    digest.update(b.data(),riff_header);
    rxsecure::Array<uint8_t,block_size> buffer;
    for(size_t i=riff_header;i<b.size();i+=block_size){
        checkpoint(check);
        const size_t n=std::min(block_size,b.size()-i);
        std::copy_n(b.data()+i,n,buffer.data());
        for(size_t j=0;j<n;j+=2)buffer[j]&=254;
        digest.update(buffer.data(),n);
    }
    return digest.finish();
}
struct Keys {
    rxsecure::Split order{32},header{32},body{32};
    Keys(const SecretKey& key,const Target& target,const rxsecure::Split& pepper,
         const Bytes& fp,const Check& check){
        if(key.size()!=1280||pepper.size()!=32)invalid();
        checkpoint(check);
        auto input=rxsecure::hmac_blake2b(key,target.data(),target.size());
        rxsecure::Array<uint8_t,64> root;
        // Same memory/time floor as RXC, not an inexpensive verifier for K
        // even if the separately held target and pepper have been disclosed.
        rxargon::derive(input.data(),input.size(),fp.data(),fp.size(),root.data(),
                        root.size(),MEMORY_KIB,PASSES,1,nullptr,0,&pepper,
                        reinterpret_cast<const uint8_t*>(domain),sizeof(domain)-1);
        rxsecure::Split prk{64};prk.capture(root.data(),root.size());
        wipe(root.data(),root.size());
        wipe(input.data(),input.size());
        auto expand=[&](const char* label){
            return rxsecure::hkdf_expand(prk,reinterpret_cast<const uint8_t*>(label),
                                         std::strlen(label),32);
        };
        order=expand("RXC/WAV/v2/order");
        header=expand("RXC/WAV/v2/header");
        body=expand("RXC/WAV/v2/body");
        checkpoint(check);
    }
};
struct Pair {size_t first,second;};
class Carrier {
    const Bytes& cover_;
    const unsigned channels_;
    const rxsecure::Split* order_;
    const Check& check_;
    size_t block_=block_size,count_=0,used_=0,offset_=0,step_=1;
    std::array<Pair,128> pairs_{};
    std::unordered_map<unsigned,size_t> pending_;
    void load(){
        checkpoint(check_);
        pending_.clear();
        count_=used_=offset_=0;step_=1;
        for(size_t pos=block_;pos<block_+block_size;pos+=2){
            const auto bin=unsigned((((pos-riff_header)/2)%channels_)<<15)|
                           (unsigned(cover_[pos+1])<<7)|(cover_[pos]>>1);
            const auto added=pending_.emplace(bin,pos);
            if(!added.second){
                const auto other=added.first->second;
                pending_.erase(added.first);
                if((cover_[other]^cover_[pos])&1)pairs_[count_++]={other,pos};
            }
        }
        if(count_&&order_){
            rxsecure::Array<uint8_t,8> index;
            store64(index.data(),block_);
            const auto seed=rxsecure::hmac_blake2b(*order_,index.data(),index.size());
            offset_=size_t(load64(seed.data())%count_);
            step_=size_t(load64(seed.data()+8)%count_);if(!step_)step_=1;
            for(;;++step_){
                auto a=step_,b=count_;
                while(b){auto next=a%b;a=b;b=next;}
                if(a==1)break;
            }
        }
        block_+=block_size;
    }
public:
    Carrier(const Bytes& cover,unsigned channels,const rxsecure::Split* order,
            const Check& check):cover_(cover),channels_(channels),order_(order),check_(check){
        pending_.reserve(block_size/2);
    }
    bool next(Pair& pair){
        while(used_==count_){
            if(block_>cover_.size()||cover_.size()-block_<block_size)return false;
            load();
        }
        pair=pairs_[(offset_+used_++*step_)%count_];return true;
    }
    void put(Bytes& cover,const uint8_t* data,size_t n){
        for(size_t i=0;i<n;++i)for(unsigned bit=8;bit--!=0;){
            Pair pair;
            if(!next(pair))throw std::runtime_error("WAV sem capacidade para o conteiner");
            if((cover[pair.first]&1)!=((data[i]>>bit)&1))
                std::swap(cover[pair.first],cover[pair.second]);
        }
    }
    Bytes take(size_t n){
        Bytes result(n);
        for(auto& byte:result)for(unsigned bit=0;bit<8;++bit){
            Pair pair;if(!next(pair))invalid();
            byte=uint8_t((byte<<1)|(cover_[pair.first]&1));
        }
        return result;
    }
};
void append(Bytes& bytes,const uint8_t* p,size_t n){bytes.insert(bytes.end(),p,p+n);}
Bytes associated(const Bytes& fp){
    Bytes bytes(reinterpret_cast<const uint8_t*>(domain),
                reinterpret_cast<const uint8_t*>(domain)+sizeof(domain)-1);
    append(bytes,fp.data(),fp.size());
    return bytes;
}
void check_length(size_t size,size_t cover){
    if(size<inner_overhead||size>MAX_ENVELOPE||cover/32<prefix_size+tag_size||
       size>cover/32-prefix_size-tag_size)invalid();
}
}
bool is_riff(const Bytes& bytes){return magic(bytes,0,"RIFF",4);}
void require_capacity(const Bytes& cover,size_t inner_bytes,const Check& check){
    const auto channels=profile(cover);
    check_length(inner_bytes,cover.size());
    Carrier carrier(cover,channels,nullptr,check);
    Pair pair;
    for(size_t i=0;i<(inner_bytes+prefix_size+tag_size)*8;++i)
        if(!carrier.next(pair))throw std::runtime_error("WAV sem capacidade para o conteiner");
    checkpoint(check);
}
Bytes pack(Bytes cover,const Bytes& inner,const SecretKey& key,const Target& target,
           const rxsecure::Split& pepper,const Check& check){
    const auto channels=profile(cover);
    check_length(inner.size(),cover.size());
    if(!archive(inner))invalid();
    auto fp=fingerprint(cover,check);
    Keys keys(key,target,pepper,fp,check);
    Hash nonce{};rx_secure_random(nonce.data(),nonce_size);
    Bytes length(4);
    for(unsigned i=0;i<4;++i)length[i]=uint8_t(inner.size()>>(8*i));
    auto aad=associated(fp);
    AeadTag length_tag{},body_tag{};
    const auto sealed_length=aead_seal(keys.header,nonce,aad,length,length_tag);
    append(aad,sealed_length.data(),sealed_length.size());
    append(aad,length_tag.data(),length_tag.size());
    const auto sealed_body=aead_seal(keys.body,nonce,aad,inner,body_tag);
    Carrier carrier(cover,channels,&keys.order,check);
    carrier.put(cover,nonce.data(),nonce_size);
    carrier.put(cover,sealed_length.data(),sealed_length.size());
    carrier.put(cover,length_tag.data(),length_tag.size());
    carrier.put(cover,sealed_body.data(),sealed_body.size());
    carrier.put(cover,body_tag.data(),body_tag.size());
    checkpoint(check);
    return cover;
}
Bytes unpack(const Bytes& cover,const SecretKey& key,const Target& target,
             const rxsecure::Split& pepper,const Check& check){
    const auto channels=profile(cover);
    check_length(inner_overhead,cover.size());
    auto fp=fingerprint(cover,check);
    Keys keys(key,target,pepper,fp,check);
    Carrier carrier(cover,channels,&keys.order,check);
    Hash nonce{};const auto prefix=carrier.take(prefix_size);
    std::copy_n(prefix.data(),nonce_size,nonce.data());
    const Bytes sealed_length(prefix.begin()+nonce_size,prefix.begin()+nonce_size+4);
    AeadTag length_tag{},body_tag{};
    std::copy_n(prefix.data()+nonce_size+4,tag_size,length_tag.data());
    auto aad=associated(fp);Bytes length,inner;
    if(!aead_open(keys.header,nonce,aad,sealed_length,length_tag,length)||length.size()!=4)
        invalid();
    const auto size=le(length.data(),4);
    check_length(size,cover.size());
    append(aad,sealed_length.data(),sealed_length.size());
    append(aad,length_tag.data(),length_tag.size());
    const auto sealed_body=carrier.take(size),raw_tag=carrier.take(tag_size);
    std::copy_n(raw_tag.data(),tag_size,body_tag.data());
    if(!aead_open(keys.body,nonce,aad,sealed_body,body_tag,inner)||
       !archive(inner))invalid();
    checkpoint(check);
    return inner;
}
} }
