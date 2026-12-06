// Exercise the exact CLI parser with synthetic pipe bytes, including fd 0.
// Page-lock wrappers exist only in this separately linked test executable.
#define main rxc_cli_entry_for_test
#include "../../cifra/main.cpp"
#undef main
#include <cstdio>
extern "C" int __wrap_rx_direct_mlock(const void*,size_t){return 0;}
extern "C" int __wrap_rx_direct_mlockall(int){return 0;}
int main(){try{
    unsigned checks=0;
    auto check=[&](bool ok,const char* name){if(!ok)throw std::runtime_error(name);++checks;std::cout<<"PASS "<<name<<'\n';};
    auto attempt=[&](size_t size,bool want_ok){
        int fds[2];if(pipe(fds))throw std::runtime_error("pipe");
        uint8_t synthetic[33];for(unsigned i=0;i<33;++i)synthetic[i]=uint8_t(i);
        if(write(fds[1],synthetic,size)!=ssize_t(size))throw std::runtime_error("write");close(fds[1]);
        int saved=dup(0);if(dup2(fds[0],0)<0)throw std::runtime_error("dup2");if(fds[0]!=0)close(fds[0]);
        bool ok=false;try{auto result=read_pepper_pipe("0");ok=cifra::equal(result.data(),synthetic,32);}catch(const std::exception&){}
        if(saved>=0){dup2(saved,0);close(saved);}else close(0);
        check(ok==want_ok,size==32?"stdin pipe accepts exactly 32 bytes":"wrong pipe length rejected");
    };
    attempt(32,true);attempt(31,false);attempt(33,false);attempt(0,false);
    FILE* regular=tmpfile();if(!regular)throw std::runtime_error("tmpfile");
    bool rejected=false;try{read_pepper_pipe(std::to_string(fileno(regular)));}catch(const std::exception&){rejected=true;}fclose(regular);
    check(rejected,"regular file descriptor rejected");
    rejected=false;try{epoch_number("0");}catch(const std::exception&){rejected=true;}
    check(rejected,"policy epoch zero remains rejected");
    std::cout<<"PASS: "<<checks<<" CLI pipe checks; synthetic bytes and page-lock stubs\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
