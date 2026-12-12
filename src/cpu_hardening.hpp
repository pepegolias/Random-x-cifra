#pragma once
#include <vector>
#include <cstddef>
namespace rxargon {
void require_hardened_cpu();
std::vector<int> available_physical_cpus();
unsigned topology_lanes();
std::vector<int> physical_cpus(unsigned count);
void pin_current_thread(int cpu);
void require_indirect_branch_mitigation();
void require_branch_history_policy();
void flush_cache_range(const void*,size_t);
}
