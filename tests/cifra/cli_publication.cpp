#include "pending_file.hpp"
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

using cifra::output::PendingFile;
namespace {
unsigned checks=0,scenarios=0;
void require(bool condition,const char* message){++checks;if(!condition)throw std::logic_error(message);}
struct Directory {
    std::string path;
    Directory(){char pattern[]="/tmp/randomx-publication-fixture-XXXXXX";char* p=::mkdtemp(pattern);if(!p)throw std::runtime_error("mkdtemp");path=p;}
    std::vector<std::string> entries() const {
        std::vector<std::string> result;DIR* d=::opendir(path.c_str());if(!d)throw std::runtime_error("opendir");
        while(auto* e=::readdir(d)){std::string n=e->d_name;if(n!="."&&n!="..")result.push_back(n);}
        ::closedir(d);return result;
    }
    ~Directory(){for(const auto& n:entries())::unlink((path+"/"+n).c_str());::rmdir(path.c_str());}
    std::string file(const char* n)const{return path+"/"+n;}
};
bool exists(const std::string& path){struct stat s;return ::lstat(path.c_str(),&s)==0;}
std::vector<uint8_t> bytes(size_t n){std::vector<uint8_t> v(n);for(size_t i=0;i<n;++i)v[i]=uint8_t((i*29+17)%251);return v;}
std::vector<uint8_t> read(const std::string& path){std::ifstream in(path,std::ios::binary);require(bool(in),"published file readable");return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),std::istreambuf_iterator<char>());}
void create_external(const std::string& path){std::ofstream out(path,std::ios::binary);out<<"unrelated-public-fixture";out.close();require(bool(out),"external file created");}
void external_unchanged(const std::string& path){auto b=read(path);require(std::string(b.begin(),b.end())=="unrelated-public-fixture","unrelated file preserved");}
void published(const std::string& path,const std::vector<uint8_t>& data){struct stat st;require(::stat(path.c_str(),&st)==0,"published stat");require((st.st_mode&0777)==0600,"private file mode");require(S_ISREG(st.st_mode),"regular output");require(read(path)==data,"exact published content");}
void no_temporary(const Directory& dir){for(const auto& name:dir.entries())require(name.find(".tmp.")==std::string::npos,"no orphan temporary");}

struct PollFailure:std::runtime_error{PollFailure():std::runtime_error("injected observer failure"){};};

unsigned single(size_t size,unsigned fail){
    ++scenarios;Directory d;auto payload=bytes(size);auto path=d.file("output");unsigned polls=0;bool failed=false;
    auto check=[&](){++polls;if(fail&&polls==fail)throw PollFailure();};
    try{PendingFile f(path,payload.data(),payload.size(),check);require(!exists(path),"destination absent during staging");f.publish();f.retain();}
    catch(const PollFailure&){failed=true;}
    require(failed==(fail!=0),"expected single failure");require(fail?polls==fail:polls>0,"single poll count stops at failure");
    if(failed){require(!exists(path),"single failure rolls back destination");require(d.entries().empty(),"single failure removes temporary");}
    else{published(path,payload);require(d.entries().size()==1,"one retained output");}
    no_temporary(d);return polls;
}

unsigned double_output(unsigned fail){
    ++scenarios;Directory d;auto first=bytes(65537),second=bytes(131073);unsigned polls=0;bool failed=false;
    auto a=d.file("target"),b=d.file("ciphertext");
    auto check=[&](){++polls;if(fail&&polls==fail)throw PollFailure();};
    try{
        PendingFile f(a,first.data(),first.size(),check),g(b,second.data(),second.size(),check);
        require(!exists(a)&&!exists(b),"both outputs absent before publish");
        f.publish();g.publish();f.retain();g.retain();
    }catch(const PollFailure&){failed=true;}
    require(failed==(fail!=0),"expected pair failure");require(fail?polls==fail:polls>0,"pair poll count stops at failure");
    if(failed){require(!exists(a)&&!exists(b),"pair failure rolls back all own links");require(d.entries().empty(),"pair failure leaves no temporary");}
    else{published(a,first);published(b,second);require(d.entries().size()==2,"two retained outputs");}
    no_temporary(d);return polls;
}

void existing_at_construction(){
    ++scenarios;Directory d;auto p=d.file("existing");create_external(p);auto data=bytes(4);bool failed=false;unsigned polls=0;
    try{PendingFile f(p,data.data(),data.size(),[&](){++polls;});f.publish();f.retain();}catch(const std::runtime_error&){failed=true;}
    require(failed&&polls==1,"existing path rejected after entry check");external_unchanged(p);require(d.entries().size()==1,"no staging on existing path");
}
void conflict_at_publish(bool pair){
    ++scenarios;Directory d;auto a=d.file("first"),b=d.file("second");auto data=bytes(7);bool failed=false;
    try{
        PendingFile f(a,data.data(),data.size());
        if(pair){PendingFile g(b,data.data(),data.size());create_external(b);f.publish();g.publish();f.retain();g.retain();}
        else{create_external(a);f.publish();f.retain();}
    }catch(const std::runtime_error&){failed=true;}
    require(failed,"publication conflict rejected");
    if(pair){require(!exists(a),"first link rolled back after second conflict");external_unchanged(b);}
    else external_unchanged(a);
    require(d.entries().size()==1,"only unrelated conflicting file remains");no_temporary(d);
}
void replacement_inode(){
    ++scenarios;Directory d;auto p=d.file("replace");auto data=bytes(9);ino_t owned=0,replacement=0;
    {PendingFile f(p,data.data(),data.size());f.publish();struct stat st;require(::lstat(p.c_str(),&st)==0,"own inode available");owned=st.st_ino;
     require(::unlink(p.c_str())==0,"remove own link while temporary retains inode");create_external(p);require(::lstat(p.c_str(),&st)==0,"replacement stat");replacement=st.st_ino;require(replacement!=owned,"distinct replacement inode");}
    external_unchanged(p);require(d.entries().size()==1,"replacement survives cleanup");no_temporary(d);
}
void optional_callback(){
    ++scenarios;Directory d;auto p=d.file("optional");auto data=bytes(131073);
    {PendingFile f(p,data.data(),data.size());f.publish();f.retain();}
    published(p,data);require(d.entries().size()==1,"empty callback supported");no_temporary(d);
}
void unpublished_destruction(){
    ++scenarios;Directory d;auto p=d.file("unpublished");auto data=bytes(8);
    {PendingFile f(p,data.data(),data.size());require(!exists(p),"unpublished destination absent");require(d.entries().size()==1,"staged temporary exists");}
    require(d.entries().empty(),"unpublished scope exit cleans temporary");
}
void observed_chunks(){
    ++scenarios;Directory d;auto p=d.file("chunks");auto data=bytes(131073);std::vector<size_t> sizes;unsigned polls=0;
    auto check=[&](){++polls;auto names=d.entries();if(names.empty()){sizes.push_back(0);return;}
        struct stat st;require(::stat((d.path+"/"+names.front()).c_str(),&st)==0,"observed temporary stat");sizes.push_back(size_t(st.st_size));};
    {PendingFile f(p,data.data(),data.size(),check);f.publish();f.retain();}
    require(sizes.size()==polls&&polls>0,"one observation per check");
    require(sizes.front()==0&&sizes.back()==data.size(),"staging observed before and after writes");
    unsigned increases=0;for(size_t i=1;i<sizes.size();++i){require(sizes[i]>=sizes[i-1],"staging grows monotonically");require(sizes[i]-sizes[i-1]<=65536,"at most64KiB written between observations");if(sizes[i]>sizes[i-1])++increases;}
    require(increases==3,"payload requires three observed write chunks");
    published(p,data);no_temporary(d);
}
}
int main(){
 try{
    for(size_t size:{size_t(0),size_t(131073)}){unsigned observed=single(size,0);for(unsigned fail=1;fail<=observed;++fail)single(size,fail);}
    unsigned paired=double_output(0);for(unsigned fail=1;fail<=paired;++fail)double_output(fail);
    existing_at_construction();conflict_at_publish(false);conflict_at_publish(true);replacement_inode();optional_callback();unpublished_destruction();observed_chunks();
    std::cout<<"RESULT checks="<<checks<<" scenarios="<<scenarios<<" real_filesystem=true synthetic_observer=true\n";
    return 0;
 }catch(const std::exception& e){std::cerr<<"FAIL scenario="<<scenarios<<" checks="<<checks<<" reason="<<e.what()<<'\n';return 1;}
}
