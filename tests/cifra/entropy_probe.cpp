// Test entry point only. No platform bypass or fixture in the production CLI.
#include "remote_random.hpp"
#include "cifra.hpp"
#include <cstring>
#include <csignal>
#include <cstdio>
#include <stdexcept>

// Only this test binary substitutes the kernel's page-lock limit.
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
static volatile std::sig_atomic_t stopped=0;
static void interrupt(int){stopped=1;}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    try{
        if(std::signal(SIGINT,interrupt)==SIG_ERR)return 2;
        if(std::strcmp(argv[1],"wide-nonces")==0){
            const auto nonces=cifra::remote::wide_nonces(&stopped);
            return std::fwrite(nonces.root.data(),1,nonces.root.size(),stdout)==nonces.root.size() &&
                std::fwrite(nonces.kdk.data(),1,nonces.kdk.size(),stdout)==nonces.kdk.size()?0:2;
        }
        const auto count=std::stoul(argv[1]);
        if(!count||count>cifra::remote::MAX_BYTES)return 2;
        rxsecure::Bytes bytes(count);
        cifra::remote::fill(bytes.data(),count,&stopped);
        return std::fwrite(bytes.data(),1,bytes.size(),stdout)==bytes.size()?0:2;
    }catch(const std::exception&){
        return stopped?130:1; // Never print response bytes when refused.
    }
}
