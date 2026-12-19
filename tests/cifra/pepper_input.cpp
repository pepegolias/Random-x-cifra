// Exercise the exact CLI parser with synthetic pipe bytes, including fd 0.
// Page-lock wrappers exist only in this separately linked test executable.
#define main rxc_cli_entry_for_test
#include "../../cifra/main.cpp"
#undef main
#include <cstdio>
#include <sstream>
#include <cstdlib>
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
    auto dialogue=[&](const std::string& reply,bool expect_ok) {
        int fds[2];if(pipe(fds))throw std::runtime_error("fixture pipe");
        FD reader(fds[0]);
        const auto sent=write(fds[1],reply.data(),reply.size());close(fds[1]);
        if(sent!=ssize_t(reply.size()))throw std::runtime_error("fixture write");
        bool ok=false;
        try{
            const auto result=read_pepper_pinentry(std::to_string(reader.value));
            check(result[0]==0xab&&result[31]==0xab,"hex is decoded inside the protected parser");
            ok=true;
        }catch(const std::exception& e){
            if(std::string(e.what()).find("FIXTURE-NOT-A-PEPPER")!=std::string::npos)throw;
        }
        check(ok==expect_ok,"Pinentry fixture accepts exact successful reply only");
    };
    std::string fixture_hex;for(int i=0;i<32;++i)fixture_hex+="aB";
    const std::string greet="OK Pinentry active\nOK\n";
    dialogue(greet+"D "+fixture_hex+"\nOK\nOK closing connection\n",true);
    dialogue(greet+"ERR canceled\n",false);
    dialogue(greet+"D "+fixture_hex.substr(0,63)+"\nOK\n",false);
    dialogue(greet+"D "+fixture_hex+"00\nOK\n",false);
    dialogue(greet+"D FIXTURE-NOT-A-PEPPER\nOK\n",false);
    dialogue(greet+"D "+fixture_hex+"\n",false);
    dialogue(greet+"D "+fixture_hex+"\nOK\nD "+fixture_hex+"\nOK\n",false);
    dialogue(greet+std::string(513,'S')+"\n",false);
    FILE* regular=tmpfile();if(!regular)throw std::runtime_error("tmpfile");
    bool rejected=false;try{read_pepper_pipe(std::to_string(fileno(regular)));}catch(const std::exception&){rejected=true;}fclose(regular);
    check(rejected,"regular file descriptor rejected");
    rejected=false;try{epoch_number("0");}catch(const std::exception&){rejected=true;}
    check(rejected,"policy epoch zero remains rejected");
    auto cli_error=[&](std::vector<std::string> words,const char* expected) {
        std::vector<char*> argv;for(auto& w:words)argv.push_back(&w[0]);
        std::ostringstream err;auto* previous=std::cerr.rdbuf(err.rdbuf());
        const int result=run_main(int(argv.size()),argv.data());std::cerr.rdbuf(previous);
        check(result==1&&err.str().find(expected)!=std::string::npos&&
              err.str().find("synthetic-secret")==std::string::npos,"invalid argument redacted by CLI");
    };
    cli_error({"cifra","info","synthetic-secret"},"Opcao invalida");
    cli_error({"cifra","info","--synthetic-secret","value"},"Opcao desconhecida");
    cli_error({"cifra","info","--in","synthetic-secret","--in","synthetic-secret"},"Opcao invalida");
    char dir[]="/tmp/rxc-no-keylog-XXXXXX";
    check(::mkdtemp(dir)!=nullptr,"private TLS fixture directory");
    const std::string keylog=std::string(dir)+"/synthetic-secret-keylog";
    struct Temp { const char* path; const std::string& file; ~Temp(){::unlink(file.c_str());::rmdir(path);} } cleanup{dir,keylog};
    for(const char* value:{keylog.c_str(),""}) {
        check(::setenv("SSLKEYLOGFILE",value,1)==0,"test sets TLS keylog variable");
        bool blocked=false;
        try{cifra::remote::request(1,nullptr);}
        catch(const std::exception& ex){const std::string error=ex.what();
            blocked=error.find("SSLKEYLOGFILE")!=std::string::npos&&error.find(keylog)==std::string::npos;}
        ::unsetenv("SSLKEYLOGFILE");
        check(blocked&&::access(keylog.c_str(),F_OK)!=0,"TLS key logging rejected without creating file or exposing path");
    }
    std::cout<<"PASS: "<<checks<<" CLI privacy and pipe checks; synthetic bytes and page-lock stubs\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
