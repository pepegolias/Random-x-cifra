#include "split_crypto.hpp"
#include "blake2/blake2.h"
#include <cstring>

namespace rxsecure {
namespace {
const uint64_t iv[8]={0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
const uint8_t sigma[12][16]={
 {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
 {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
 {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},
 {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
 {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},
 {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
 {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},
 {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
 {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},
 {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0},
 {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
 {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3}};
uint64_t rotate(uint64_t x,unsigned n){return (x>>n)|(x<<(64-n));}
class Hmac {
    Split inner_{128},outer_{128};
public:
    explicit Hmac(const Split& key){
        if(key.size()>128){
            SplitBlake hash;hash.update(key,0,key.size());auto digest=hash.finish();
            Split normalized(digest.size());normalized.capture(digest.data(),digest.size());
            inner_.copy(0,normalized,0,normalized.size());outer_.copy(0,normalized,0,normalized.size());
        }else{
            inner_.copy(0,key,0,key.size());outer_.copy(0,key,0,key.size());
        }
        inner_.xor_constant(0x36);outer_.xor_constant(0x5c);
    }
    Split run(const Split& previous,const uint8_t* info,size_t size,uint8_t counter){
        SplitBlake inner;inner.update(inner_,0,128);inner.update(previous,0,previous.size());
        inner.update(info,size);inner.update(&counter,1);auto digest=inner.finish();
        SplitBlake outer;outer.update(outer_,0,128);outer.update(digest.data(),digest.size());
        auto result=outer.finish();Split shared(64);shared.capture(result.data(),result.size());return shared;
    }
    Bytes digest(const uint8_t* input,size_t size){
        SplitBlake inner;inner.update(inner_,0,128);inner.update(input,size);auto d=inner.finish();
        SplitBlake outer;outer.update(outer_,0,128);outer.update(d.data(),d.size());return outer.finish();
    }
};
}
SplitBlake::SplitBlake(size_t output):buffer_(128),output_(output){
    if(!output||output>64)throw std::invalid_argument("BLAKE2b: tamanho invalido");
    std::copy(iv,iv+8,h_.begin());h_[0]^=0x01010000u^uint64_t(output);
}
void SplitBlake::add_count(size_t n){uint64_t old=count_;count_+=n;if(count_<old)++high_;}
void SplitBlake::compress(bool last){
    Array<uint64_t,16> v;
    std::copy(h_.begin(),h_.end(),v.begin());std::copy(iv,iv+8,v.begin()+8);
    v[12]^=count_;v[13]^=high_;if(last)v[14]=~v[14];
    for(unsigned r=0;r<12;++r){
        auto g=[&](unsigned a,unsigned b,unsigned c,unsigned d,unsigned m){
            unsigned x=sigma[r][m]*8,y=sigma[r][m+1]*8;
            v[a]=rx_split_add64(buffer_.share_a(x),buffer_.share_b(x),v[a]+v[b]);
            v[d]=rotate(v[d]^v[a],32);v[c]+=v[d];v[b]=rotate(v[b]^v[c],24);
            v[a]=rx_split_add64(buffer_.share_a(y),buffer_.share_b(y),v[a]+v[b]);
            v[d]=rotate(v[d]^v[a],16);v[c]+=v[d];v[b]=rotate(v[b]^v[c],63);
        };
        g(0,4,8,12,0);g(1,5,9,13,2);g(2,6,10,14,4);g(3,7,11,15,6);
        g(0,5,10,15,8);g(1,6,11,12,10);g(2,7,8,13,12);g(3,4,9,14,14);
    }
    for(unsigned i=0;i<8;++i)h_[i]^=v[i]^v[i+8];
}
void SplitBlake::update(const uint8_t* p,size_t n){
    if(finished_||(!p&&n))throw std::invalid_argument("BLAKE2b: estado invalido");
    while(n){
        if(used_==128){add_count(128);compress(false);used_=0;}
        size_t take=std::min(n,128-used_);buffer_.set(used_,p,take);used_+=take;p+=take;n-=take;
    }
}
void SplitBlake::update(const Split& s,size_t offset,size_t n){
    if(finished_||offset>s.size()||n>s.size()-offset)throw std::invalid_argument("BLAKE2b: fragmentos invalidos");
    while(n){
        if(used_==128){add_count(128);compress(false);used_=0;}
        size_t take=std::min(n,128-used_);buffer_.copy(used_,s,offset,take);used_+=take;offset+=take;n-=take;
    }
}
Bytes SplitBlake::finish(){
    if(finished_)throw std::logic_error("BLAKE2b ja finalizado");
    add_count(used_);buffer_.zeros(used_,128-used_);compress(true);finished_=true;
    Bytes out(output_);for(size_t i=0;i<output_;++i)out[i]=uint8_t(h_[i/8]>>(8*(i%8)));
    rx_secure_wipe(h_.data(),h_.size()*sizeof(uint64_t));buffer_.clear();return out;
}
Bytes split_blake_long(const Split& input,size_t output){
    if(!output||output>UINT32_MAX)throw std::invalid_argument("H': tamanho invalido");
    uint8_t size[4];for(unsigned i=0;i<4;++i)size[i]=uint8_t(output>>(8*i));
    SplitBlake first(std::min(output,size_t(64)));first.update(size,4);first.update(input,0,input.size());
    Bytes value=first.finish();if(output<=64)return value;
    Bytes out(output);size_t at=0;
    while(output-at>64){
        std::copy_n(value.data(),32,out.data()+at);at+=32;
        if(output-at>64){Bytes next(64);if(blake2b(next.data(),64,value.data(),64,nullptr,0))throw std::runtime_error("H' falhou");value.swap(next);}
    }
    if(blake2b(out.data()+at,output-at,value.data(),64,nullptr,0))throw std::runtime_error("H' final falhou");
    return out;
}
Bytes hmac_blake2b(const Split& key,const uint8_t* input,size_t size){return Hmac(key).digest(input,size);}
Split hkdf_expand(const Split& prk,const uint8_t* info,size_t size,size_t length){
    if(prk.size()<64||length>255*64||(!info&&size))throw std::invalid_argument("HKDF-Expand: parametros invalidos");
    Hmac hmac(prk);Split output(length),previous(0);size_t at=0;
    for(unsigned i=1;at<length;++i){
        previous=hmac.run(previous,info,size,uint8_t(i));
        size_t n=std::min(length-at,size_t(64));output.copy(at,previous,0,n);at+=n;
    }
    return output;
}
Split derive_wide_v18(WideRole role,const Split& secret,const WideNonce& nonce,
                      const uint8_t* context,size_t size){
    const auto purpose=static_cast<uint8_t>(role);
    if(purpose<1||purpose>5||secret.size()!=1280||(!context&&size))
        throw std::invalid_argument("Derivacao larga v18: entrada invalida");
    const size_t length=(role==WideRole::mac||role==WideRole::aead)?32:1280;
    Split output(length);
    std::array<uint8_t,128> prefix{{'R','X','C','/','W','I','D','E',18,purpose}};
    std::copy(nonce.begin(),nonce.end(),prefix.begin()+16);
    for(unsigned i=0;i<8;++i)prefix[48+i]=uint8_t(uint64_t(size)>>(8*i));
    for(size_t at=0;at<length;at+=64){
        prefix[10]=uint8_t(at/64);
        SplitBlake hash;
        hash.update(prefix.data(),prefix.size());
        hash.update(secret,0,secret.size());
        hash.update(context,size);
        auto block=hash.finish();
        output.set(at,block.data(),std::min(length-at,size_t(64)));
    }
    return output;
}
DerivedKeys partition_keys_v18(Split&& input,const WideNonce& nonce,
                               const uint8_t* context,size_t size){
    Split kdk(std::move(input));DerivedKeys keys;
    keys.dek=derive_wide_v18(WideRole::dek,kdk,nonce,context,size);
    keys.mac=derive_wide_v18(WideRole::mac,kdk,nonce,context,size);
    keys.aead=derive_wide_v18(WideRole::aead,kdk,nonce,context,size);
    kdk.clear();
    return keys;
}
DerivedKeys partition_keys(Split&& input,const uint8_t* context,size_t size){
    // Move ownership into this scope: even a failure destroys both shares.
    Split kdk(std::move(input));DerivedKeys keys;
    if(!context&&size)throw std::invalid_argument("HKDF: contexto nulo");
    const char dek[]="RXC/DEK/v15",mac[]="RXC/AUTHKEY/v15";
    auto info=[&](const char* label){
        size_t n=std::strlen(label);Bytes bytes(label,label+n);
        for(unsigned i=0;i<8;++i)bytes.push_back(uint8_t(uint64_t(size)>>(8*i)));
        if(size)bytes.insert(bytes.end(),context,context+size);return bytes;
    };
    auto di=info(dek);keys.dek=hkdf_expand(kdk,di.data(),di.size(),1280);
    auto mi=info(mac);keys.mac=hkdf_expand(kdk,mi.data(),mi.size(),32);
    auto ai=info("RXC/AEADKEY/v15");keys.aead=hkdf_expand(kdk,ai.data(),ai.size(),32);
    kdk.clear(); // Both random->zero passes complete before encryption starts.
    return keys;
}
}
