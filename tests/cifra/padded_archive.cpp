#include "padded_archive.hpp"
#include <cstdio>
#include <stdexcept>
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
namespace {
unsigned n=0;
void check(bool p,const char* why){if(!p)throw std::runtime_error(why);++n;}
}
int main(){try{
    using namespace cifra;
    const Bytes key(32,0x71),wrong(32,0x72);
    Envelope e;
    e.day=20261212;e.group=e.user=e.policy.epoch=1;e.policy.lanes=e.policy.cache_lanes=4;
    e.version=GRAPH_FORMAT_VERSION;e.plain_size=5;e.ciphertext={5,4,3,2,1};
    const auto first=e.serialize();
    e.plain_size=7;e.ciphertext={1,2,3,4,5,6,7};
    const auto second=e.serialize();
    const auto packed=padding::pack(first,key), other=padding::pack(second,key);
    check(packed.size()==other.size()&&packed.size()==padding::Header+padding::Bucket+padding::Tag,
          "different archive lengths share a bucket");
    check(padding::pack(first,key)!=packed,"fresh random per-envelope nonce and padding");
    Bytes out;
    check(padding::unpack(packed,key,out)&&out==first,"original archive restored exactly");
    check(padding::pack(first,key,2).size()==padding::Header+padding::Bucket*2+padding::Tag,"manual larger bucket");
    const Bytes sentinel{9,8,7};out=sentinel;
    check(!padding::unpack(packed,wrong,out)&&out==sentinel,"wrong key never publishes");
    for(size_t i:{size_t(0),8ul,padding::Header,packed.size()-1}){
        auto bad=packed;bad[i]^=1;
        check(!padding::unpack(bad,key,out)&&out==sentinel,"header, nonce, payload and tag tampering rejected");
    }
    auto extra=packed;extra.push_back(0);
    check(!padding::unpack(extra,key,out)&&out==sentinel,"size extension rejected");
    bool refused=false;
    try{(void)padding::pack(sentinel,key);}catch(const std::exception&){refused=true;}
    check(refused,"nonarchive rejected");
    std::printf("PASS %u labeled padding package checks\n",n);return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
