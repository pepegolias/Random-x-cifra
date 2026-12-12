#include "argon2_worker_arena.hpp"
#include "secure_memory.hpp"
#include <cerrno>
#include <cstdio>
#include <fstream>
#include <set>
#include <stdexcept>
#include <string>
#include <sys/mman.h>

namespace {
unsigned checked=0;
void check(bool ok,const char* message){if(!ok)throw std::runtime_error(message);++checked;}
std::string permissions(uintptr_t address){
    std::ifstream maps("/proc/self/maps");std::string line;
    while(std::getline(maps,line)){
        unsigned long low=0,high=0;char flags[5]{};
        if(std::sscanf(line.c_str(),"%lx-%lx %4s",&low,&high,flags)==3&&address>=low&&address<high)return flags;
    }
    return "";
}
}
int main(){try{
    rxsecure::require();
    argon2_instance_t input{};
    input.lanes=4;input.passes=4;input.graph_profile=1;
    argon2_context local{};
    input.context_ptr=&local;
    std::set<uintptr_t> addresses;
    for(unsigned trial=0;trial<4;++trial){
        uintptr_t page=0;
        {
            rxargon::WorkerArena arena(input);
            const auto& record=arena.record();
            page=reinterpret_cast<uintptr_t>(&record);
            check(page%4096==0&&permissions(page)=="r--p","kernel enforces read-only private metadata");
            check(permissions(page-4096)=="---p"&&permissions(page+4096)=="---p","both guard pages inaccessible");
            ++input.lanes;
            check(record.lanes+1==input.lanes&&record.passes==4&&record.graph_profile==1,"snapshot is isolated from mutable input");
            check(record.context_ptr==nullptr&&record.impl==nullptr,"generic dispatch and password context not copied");
            addresses.insert(page);
        }
        unsigned char residency=0;errno=0;
        check(mincore(reinterpret_cast<void*>(page),4096,&residency)<0&&errno==ENOMEM,"arena unmapped on destruction");
    }
    check(addresses.size()>1,"independent mappings vary in address");
    std::printf("PASS %u real worker-arena checks\n",checked);
    return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
