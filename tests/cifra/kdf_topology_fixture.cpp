// Test-only replacement for the host physical-CPU inventory. It uses the
// runnable CPUs of this fixture; production never links this translation unit.
#include <sched.h>
#include <vector>
#include <stdexcept>
extern "C" std::vector<int> __wrap__ZN7rxargon13physical_cpusEj(unsigned n) {
    cpu_set_t available;CPU_ZERO(&available);
    if(sched_getaffinity(0,sizeof(available),&available))
        throw std::runtime_error("fixture CPU affinity unavailable");
    std::vector<int> cpus;
    for(int cpu=0;cpu<CPU_SETSIZE&&cpus.size()<n;++cpu) {
        if(CPU_ISSET(cpu,&available))cpus.push_back(cpu);
    }
    if(cpus.empty())throw std::runtime_error("fixture has no runnable CPU");
    // Correctness of synthetic block results does not require exclusive CPUs.
    cpus.resize(n,cpus.front());
    return cpus;
}

// Test-only host-policy substitution; no mask or seccomp bypass.
extern "C" void __wrap__ZN7rxargon34require_indirect_branch_mitigationEv(){}
