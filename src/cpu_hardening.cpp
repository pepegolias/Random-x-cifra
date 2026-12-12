#include "cpu_hardening.hpp"
#include "kdf_cpu_policy.hpp"
#include "direct_syscalls.h"
#include <sys/syscall.h>
#include "argon2.h"
#include "argon2_core.h"
#include <cpuid.h>
#include <emmintrin.h>
#include <pthread.h>
#include <sched.h>
#include <fstream>
#include <set>
#include <string>
#include <stdexcept>
#include <cstdint>
#include <limits>
namespace rxargon {
namespace {
struct Caps {
    bool avx2=false,flush=false;unsigned line=0;
    Caps(){
        __builtin_cpu_init();avx2=__builtin_cpu_supports("avx2");
        unsigned a,b,c,d;
        if(__get_cpuid(1,&a,&b,&c,&d)){
            flush=(d&(1u<<19))!=0;line=((b>>8)&255)*8;
        }
    }
};
const Caps& caps(){static const Caps c;return c;}
int topology(int cpu,const char* field){
    std::ifstream f("/sys/devices/system/cpu/cpu"+std::to_string(cpu)+"/topology/"+field);
    int value=-1;if(!(f>>value)||value<0)throw std::runtime_error("Topologia fisica de CPU indisponivel");
    return value;
}
std::set<unsigned> read_cpu_list(const std::string& path){
    std::ifstream f(path,std::ios::binary);
    if(!f)throw std::runtime_error("Topologia SMT indisponivel");
    std::string s;
    char c;
    while(f.get(c)){
        if(s.size()==65536)throw std::runtime_error("Topologia SMT excede o limite");
        s+=c;
    }
    if(!f.eof())throw std::runtime_error("Falha de leitura da topologia SMT");
    return cpupolicy::cpu_list(s);
}

}
void require_hardened_cpu(){
    const auto& c=caps();
    if(!c.avx2||!c.flush||!c.line||(c.line&(c.line-1)))
        throw std::runtime_error("Argon2id requer AVX2 habilitado pelo SO e CLFLUSH; sem fallback");
}
std::vector<int> available_physical_cpus(){
    require_hardened_cpu();
    cpu_set_t allowed;CPU_ZERO(&allowed);
    if(sched_getaffinity(0,sizeof(allowed),&allowed))throw std::runtime_error("Mascara de CPU indisponivel");
    const auto online=read_cpu_list("/sys/devices/system/cpu/online");
    std::set<std::pair<int,int>> seen;std::vector<int> result;
    for(int cpu=0;cpu<CPU_SETSIZE;++cpu)if(CPU_ISSET(cpu,&allowed)){
        const auto siblings=read_cpu_list("/sys/devices/system/cpu/cpu"+std::to_string(cpu)+"/topology/thread_siblings_list");
        if(!cpupolicy::isolated(unsigned(cpu),online,siblings))continue;
        auto core=std::make_pair(topology(cpu,"physical_package_id"),topology(cpu,"core_id"));
        if(seen.insert(core).second)result.push_back(cpu);
    }
    if(result.empty())throw std::runtime_error("Nenhum nucleo fisico permitido com irmas SMT offline");
    return result;
}
unsigned topology_lanes(){
    const auto cpus=available_physical_cpus();
    if(cpus.size()<2)throw std::runtime_error("Reserve um nucleo fisico separado para o coordenador Argon2id");
    if(cpus.size()-1>64)throw std::runtime_error("Topologia excede o limite suportado de 64 faixas; nao truncada");
    return unsigned(cpus.size()-1);
}
std::vector<int> physical_cpus(unsigned count){
    if(!count||count>65)throw std::invalid_argument("Numero de faixas invalido");
    auto result=available_physical_cpus();
    if(result.size()<count)throw std::runtime_error("Nucleos fisicos permitidos insuficientes para o perfil gravado");
    result.resize(count);return result;
}
void pin_current_thread(int cpu){
    if(cpu<0||cpu>=CPU_SETSIZE)throw std::invalid_argument("CPU invalida");
    cpu_set_t one;CPU_ZERO(&one);CPU_SET(cpu,&one);
    if(pthread_setaffinity_np(pthread_self(),sizeof(one),&one))
        throw std::runtime_error("Afinidade Argon2id falhou; operacao interrompida");
}
void require_indirect_branch_mitigation(){
    // Use the kernel's scheduler-integrated controls. No direct MSR writes.
    auto store_get=[](){return rx_direct_syscall6(SYS_prctl,PR_GET_SPECULATION_CTRL,PR_SPEC_STORE_BYPASS,0,0,0,0);};
    auto store_force=[](){return rx_direct_syscall6(SYS_prctl,PR_SET_SPECULATION_CTRL,
                                             PR_SPEC_STORE_BYPASS,PR_SPEC_FORCE_DISABLE,0,0,0);};
    if(!cpupolicy::enforce_branch(store_get,store_force))
        throw std::runtime_error("Mitigacao SSBD indisponivel");

    auto get=[](){return rx_direct_syscall6(SYS_prctl,PR_GET_SPECULATION_CTRL,PR_SPEC_INDIRECT_BRANCH,0,0,0,0);};
    auto force=[](){return rx_direct_syscall6(SYS_prctl,PR_SET_SPECULATION_CTRL,
                                             PR_SPEC_INDIRECT_BRANCH,PR_SPEC_FORCE_DISABLE,0,0,0);};
    if(!cpupolicy::enforce_branch(get,force))
        throw std::runtime_error("Mitigacao do kernel para desvios indiretos indisponivel");
}
void require_branch_history_policy(){
    std::ifstream f("/sys/devices/system/cpu/vulnerabilities/spectre_v2");
    std::string status;
    if(!std::getline(f,status)||status.size()>4096||!cpupolicy::branch_history_protected(status))
        throw std::runtime_error("Kernel nao confirma mitigacao BHI");
}
void flush_cache_range(const void* data,size_t size){
    require_hardened_cpu();if(!size)return;
    const uintptr_t start=reinterpret_cast<uintptr_t>(data);
    if(!data||size>std::numeric_limits<uintptr_t>::max()-start)throw std::invalid_argument("Intervalo de cache invalido");
    const uintptr_t line=caps().line,end=start+size;
    _mm_mfence();
    for(uintptr_t at=start&~(line-1);at<end;){
        _mm_clflush(reinterpret_cast<const void*>(at));
        if(end-at<=line)break;at+=line;
    }
    _mm_mfence();
}
}
extern "C" int rx_argon2id_fill_segment_avx2(const argon2_instance_t*,argon2_position_t);
extern "C" void rx_argon2id_fill_segment(const argon2_instance_t* instance,argon2_position_t position){
    rxargon::require_hardened_cpu();
    if(!instance||instance->type!=Argon2_id)throw std::invalid_argument("Motor exclusivo Argon2id");
    if(rx_argon2id_fill_segment_avx2(instance,position))
        throw std::runtime_error("Indice de bloco Argon2id fora dos limites");
}
extern "C" void rx_argon2id_after_slice(const argon2_instance_t* instance,unsigned pass,unsigned slice){
    if(pass!=0||slice!=1)return;
    if(!instance||instance->type!=Argon2_id)throw std::invalid_argument("Motor exclusivo Argon2id");
    // With a physical index permutation, flushing the whole protected
    // reservation subsumes the per-lane half which is no longer contiguous.
    if(instance->page_stride){
        rxargon::flush_cache_range(instance->memory,size_t(instance->memory_blocks)*sizeof(block));return;
    }
    // Called after the slice barrier: every lane has finished its first half.
    for(unsigned lane=0;lane<instance->lanes;++lane)
        rxargon::flush_cache_range(instance->memory+size_t(lane)*instance->lane_length,
                                  size_t(instance->segment_length)*2*sizeof(block));
}
