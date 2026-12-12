#include "swap_guard.hpp"
#include "secure_memory.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <stdexcept>
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
using Buffer=std::array<uint8_t,8192>;
struct View {Buffer* active;const Buffer* original;bool tamper;bool visited;};
void check(bool b,const char* msg){if(!b)throw std::runtime_error(msg);}
void inspect(void* ptr){
    auto& view=*static_cast<View*>(ptr);
    check(*view.active!=*view.original,"registered pause sees ciphertext");
    check(std::memcmp(view.active->data(),view.active->data()+4096,4096)!=0,"page nonces differ");
    if(view.tamper)(*view.active)[19]^=1;
    view.visited=true;
}
int main(){try{
    using namespace cifra::swapguard;
    check(no_active_swap("Filename Type Size Used Priority\n"),"empty swap header accepted");
    check(!no_active_swap("Filename Type Size Used Priority\n/dev/zram0 partition 3 0 0\n"),"active swap refused");
    check(!no_active_swap("too short"),"unreadable snapshot refused");
    check(strict_zero("0\n")&&!strict_zero("max\n")&&!strict_zero("3\n"),"exact cgroup zero required");
    Buffer original{},memory{};
    for(size_t i=0;i<original.size();++i)original[i]=uint8_t(i);
    memory=original;View idle{&memory,&original,false,false};
    protect_idle(memory.data(),memory.size(),inspect,&idle);
    check(idle.visited&&memory==original,"plaintext restored only after authentication");
    idle.tamper=true;idle.visited=false;
    bool refused=false;try{protect_idle(memory.data(),memory.size(),inspect,&idle);}catch(const std::runtime_error&){refused=true;}
    const Buffer zero{};
    check(idle.visited&&refused&&memory==zero,"tampered page fails and wipes entire range");
    std::puts("PASS swap policy and real ChaCha20-Poly1305 idle protection");
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
