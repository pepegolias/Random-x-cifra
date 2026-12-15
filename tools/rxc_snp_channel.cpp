// BSD-3-Clause. Public SNP report transport, not the native admission gate.
#include "snp_attestation.hpp"
#include "secure_memory.h"
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <csignal>
namespace {
int digit(char c){
    if(c>='0'&&c<='9')return c-'0';
    if(c>='a'&&c<='f')return c-'a'+10;
    if(c>='A'&&c<='F')return c-'A'+10;
    return -1;
}
template<class T> bool decode(const char* s,T& out){
    if(std::strlen(s)!=2*out.size())return false;
    for(size_t i=0;i<out.size();++i){
        int a=digit(s[2*i]),b=digit(s[2*i+1]);
        if(a<0||b<0)return false;
        out[i]=uint8_t((a<<4)|b);
    }
    return true;
}
}
int main(int argc,char** argv){
    if(argc<3||(argc!=3&&argc!=4))return 2;
    if(rx_security_require_no_new_privs()||rx_security_disable_dumps()||std::signal(SIGPIPE,SIG_IGN)==SIG_ERR)return 1;
    try{
        cifra::snp::Challenge challenge{};
        if(!decode(argv[2],challenge))return 2;
        if(argc==3&&!std::strcmp(argv[1],"prove")){
            const auto report=cifra::snp::channel_report(challenge);
            if(report.size()!=cifra::snp::ReportBytes)return 1;
            if(std::fwrite(report.data(),1,report.size(),stdout)!=report.size()||std::fflush(stdout))return 1;
            return 0;
        }
        if(argc==4&&!std::strcmp(argv[1],"verify")){
            cifra::snp::Digest binary{};
            if(!decode(argv[3],binary))return 2;
            cifra::Bytes report(cifra::snp::ReportBytes);
            if(std::fread(report.data(),1,report.size(),stdin)!=report.size()||
                std::fgetc(stdin)!=EOF||std::ferror(stdin))return 1;
            if(!cifra::snp::verify_channel_report(report,binary,challenge))return 1;
            return 0;
        }
        return 2;
    }catch(...){std::fputs("Canal SEV-SNP recusado.\n",stderr);return 1;}
}
