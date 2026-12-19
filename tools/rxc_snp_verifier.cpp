#include "snp_attestation.hpp"
#include "secure_memory.h"
#include <csignal>
#include <cstdio>
int main(){
    if(rx_security_require_no_new_privs()||rx_security_disable_dumps()||std::signal(SIGPIPE,SIG_IGN)==SIG_ERR)
        return 1;
    try{cifra::snp::serve_remote_verifier();return 0;}
    catch(...){std::fputs("Atestacao remota SEV-SNP recusada.\n",stderr);return 1;}
}
