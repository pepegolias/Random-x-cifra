#pragma once
#include "argon2_core.h"

namespace rxargon {
class WorkerArena {
    void* mapping_=nullptr;
    argon2_instance_t* record_=nullptr;
public:
    explicit WorkerArena(const argon2_instance_t&);
    ~WorkerArena();
    WorkerArena(const WorkerArena&)=delete;
    WorkerArena& operator=(const WorkerArena&)=delete;
    const argon2_instance_t& record() const noexcept {return *record_;}
};
}
