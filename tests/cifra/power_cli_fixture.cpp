// Linker-only substitute for logind in the entropy integration fixture.
#include <cerrno>
#include <cstring>
#include <spawn.h>
extern "C" int __real_posix_spawn(pid_t*,const char*,const posix_spawn_file_actions_t*,
 const posix_spawnattr_t*,char*const[],char*const[]);
extern "C" int __wrap_posix_spawn(pid_t* child,const char* path,const posix_spawn_file_actions_t* actions,
 const posix_spawnattr_t* attrs,char*const argv[],char*const env[]){
    if(!path||std::strcmp(path,"/usr/bin/systemd-inhibit")||!argv||!argv[1]||
       std::strcmp(argv[1],"--what=sleep:shutdown")||!argv[2]||std::strcmp(argv[2],"--mode=block"))
        return EINVAL;
    char name[]="/usr/bin/cat";
    char* const args[]={name,nullptr};
    return __real_posix_spawn(child,name,actions,attrs,args,env);
}
