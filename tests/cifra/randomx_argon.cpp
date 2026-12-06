#include "../../src/randomx.h"
#include <array>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <cstring>
using Hash=std::array<unsigned char,32>;
static unsigned checks=0;
static void check(bool ok,const char* message){if(!ok)throw std::runtime_error(message);++checks;std::cout<<"PASS: "<<message<<std::endl;}
int main(){try{
    auto flags=static_cast<randomx_flags>(randomx_get_flags()&~RANDOMX_FLAG_V2);
    if(flags&RANDOMX_FLAG_JIT)flags=static_cast<randomx_flags>(flags|RANDOMX_FLAG_SECURE);
    std::unique_ptr<randomx_cache,decltype(&randomx_release_cache)> cache(randomx_alloc_cache(flags),randomx_release_cache);
    if(!cache)throw std::runtime_error("cache");
    const char key[]="public-argon2id-fork-test";
    randomx_init_cache(cache.get(),key,sizeof(key)-1);
    std::unique_ptr<randomx_vm,decltype(&randomx_destroy_vm)> native(randomx_create_vm(flags,cache.get(),nullptr),randomx_destroy_vm);
    std::unique_ptr<randomx_vm,decltype(&randomx_destroy_vm)> portable(randomx_create_vm(RANDOMX_FLAG_DEFAULT,cache.get(),nullptr),randomx_destroy_vm);
    if(!native||!portable)throw std::runtime_error("vm");
    const char a[]="candidate A",b[]="candidate B";Hash ha{},hb{},hp{},ba{},bb{};
    randomx_calculate_hash(native.get(),a,sizeof(a)-1,ha.data());
    randomx_calculate_hash(portable.get(),a,sizeof(a)-1,hp.data());
    check(ha==hp,"Argon2id fork: JIT/native and portable interpreter agree");
    randomx_calculate_hash(native.get(),b,sizeof(b)-1,hb.data());
    check(ha!=hb,"different candidate blocks produce different hashes");
    randomx_calculate_hash_first(native.get(),a,sizeof(a)-1);
    randomx_calculate_hash_next(native.get(),b,sizeof(b)-1,ba.data());
    randomx_calculate_hash_last(native.get(),bb.data());
    check(ba==ha,"batch first/next agrees with single hash A");
    check(bb==hb,"batch last agrees with single hash B");
    std::cout<<"PASS: "<<checks<<" RandomX-Argon2id checks\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL: "<<e.what()<<'\n';return 1;}}
