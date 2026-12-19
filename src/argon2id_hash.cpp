#include "argon2_gpu_stream.hpp"
#include "argon2id_hash.hpp"
#include "argon2_alu_check.hpp"
#include "argon2_worker_arena.hpp"
#include <array>
#include "argon2_traffic_pages.hpp"
#include "argon2_ksm.hpp"
#include "argon2_vector_clear.h"
#include "argon2id_integrity.hpp"
#include "argon2id_schedule.hpp"
#include "cpu_hardening.hpp"
#include "argon2_core.h"
#include "blake2/blake2.h"
#include "secure_memory.hpp"
#include "split_crypto.hpp"
#include "memory_pool.hpp"
#include "dma_watch.hpp"
#include "kdf_seccomp.hpp"
#include <condition_variable>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>
extern "C" void rx_argon2id_fill_segment(const argon2_instance_t*,argon2_position_t);
extern "C" void rx_argon2id_after_slice(const argon2_instance_t*,unsigned,unsigned);
extern "C" void rxa2_fill_first_blocks(uint8_t*,const argon2_instance_t*);
namespace rxargon {
namespace {
thread_local const BoundContext* bound=nullptr;
thread_local const std::atomic<bool>* interruption=nullptr;
thread_local IdleScope::Shield idle_shield=nullptr;
void check_interruption() {
    if(interruption&&interruption->load(std::memory_order_relaxed))
        throw std::runtime_error("Argon2id interrompido");
}
}
IdleScope::IdleScope(Shield shield) noexcept:previous_(idle_shield){idle_shield=shield;}
IdleScope::~IdleScope(){idle_shield=previous_;}
InterruptionScope::InterruptionScope(const std::atomic<bool>& flag) noexcept
    :previous_(interruption){interruption=&flag;}
InterruptionScope::~InterruptionScope(){interruption=previous_;}
BoundContext::BoundContext(const rxsecure::Split& p,const uint8_t* h,size_t n,uint32_t main_p,uint32_t cache_p,bool graph_profile,bool use_gpu_stream29)
    :pepper(p),header(h),header_size(n),lanes(main_p),cache_lanes(cache_p),graph(graph_profile),gpu_stream29(use_gpu_stream29){
    if(bound||p.size()!=32||!h||!n||n>UINT32_MAX||lanes<1||lanes>64||cache_lanes!=lanes||(graph&&lanes<4))throw std::invalid_argument("Contexto de seguranca invalido");
    bound=this;
}
BoundContext::~BoundContext(){bound=nullptr;}
const BoundContext* binding(){return bound;}
uint32_t effective_lanes(){return bound?bound->lanes:LANES;}
void initial_digest(uint8_t* out,const argon2_context& ctx,argon2_type type,const rxsecure::Split* split_secret){
    if(type!=Argon2_id)throw std::invalid_argument("Motor exclusivo Argon2id");
    if(!out||(!ctx.pwd&&ctx.pwdlen))throw std::invalid_argument("Entrada Argon2id invalida");
    if(split_secret && ctx.secretlen)throw std::invalid_argument("Segredo Argon2id duplicado");
    size_t qlen=split_secret?split_secret->size():ctx.secretlen;
    if(qlen>UINT32_MAX-36 || (bound&&ctx.adlen &&
       (ctx.ad!=bound->header||ctx.adlen!=bound->header_size)))throw std::invalid_argument("Contexto Argon2id duplicado/invalido");
    rxsecure::SplitBlake h;
    auto word=[&](uint32_t x){uint8_t b[4];for(unsigned i=0;i<4;++i)b[i]=uint8_t(x>>(8*i));h.update(b,4);};
    for(uint32_t x:{ctx.lanes,ctx.outlen,ctx.m_cost,ctx.t_cost,ctx.version,uint32_t(type)})word(x);
    rxsecure::SplitBlake password_hash;password_hash.update(ctx.pwd,ctx.pwdlen);
    auto password_digest=password_hash.finish();
    word(uint32_t(password_digest.size()));h.update(password_digest.data(),password_digest.size());
    word(ctx.saltlen);h.update(ctx.salt,ctx.saltlen);
    word(uint32_t(qlen+(bound?36:0)));
    if(bound){h.update(bound->pepper,0,32);word(uint32_t(qlen));}
    if(split_secret)h.update(*split_secret,0,qlen);else h.update(ctx.secret,qlen);
    if(bound){word(uint32_t(bound->header_size));h.update(bound->header,bound->header_size);}
    else {word(ctx.adlen);h.update(ctx.ad,ctx.adlen);}
    auto digest=h.finish();std::copy(digest.begin(),digest.end(),out);
}
void prefill_noise(argon2_instance_t& instance){
    // Copy from staging with CPU stores into the protected lease. Do not
    // feed this noise to the algorithm: pass zero overwrites all blocks
    // other than the first two, which H0 explicitly initializes next.
    constexpr size_t Chunk=32*1024;
    rxsecure::Array<uint8_t,Chunk> staging{};
    const size_t total=size_t(instance.memory_blocks)*sizeof(block);
    auto* matrix=reinterpret_cast<uint8_t*>(instance.memory);
    for(size_t at=0;at<total;){
        if(!(at%(1024*1024))){
            check_interruption();
            if(auto* operation=Operation::current())operation->check_dma();
        }
        const size_t n=std::min(Chunk,total-at);
        rx_secure_random(staging.data(),n);
        std::memcpy(matrix+at,staging.data(),n);at+=n;
    }
}
void initialize_bound(argon2_instance_t* instance,argon2_context* ctx){
    require_hardened_cpu();
    if(instance->type!=Argon2_id)throw std::invalid_argument("Motor exclusivo Argon2id");
    rxsecure::Array<uint8_t,72> seed;
    initial_digest(seed.data(),*ctx,instance->type);
    instance->graph_profile=bound&&bound->graph;
    prefill_noise(*instance);
    instance->context_ptr=ctx;rxa2_fill_first_blocks(seed.data(),instance);
}
namespace {
// One bridge per fill. Every observer access is serialized, and C workers see
// only an integer cancellation result. The original exception is rethrown after
// every started worker has joined and erased its protected stack.
class FillCancellation {
    std::mutex mutex_;
    std::exception_ptr failure_;
    Operation* operation_;
    rxplatform::DmaWatch* local_;
public:
    FillCancellation(Operation* operation,rxplatform::DmaWatch* local)
        :operation_(operation),local_(local){}
    int check() noexcept {
        try {
            std::lock_guard<std::mutex> lock(mutex_);
            if(failure_)return 1;
            try {
                check_interruption();
                if(local_)local_->check();else operation_->check_dma();
                check_interruption();
            } catch(...) {failure_=std::current_exception();}
            return failure_?1:0;
        } catch(...) {rx_security_fatal("Falha de sincronizacao da interrupcao Argon2id");}
        return 1;
    }
    void fail(std::exception_ptr error) noexcept {
        try {std::lock_guard<std::mutex> lock(mutex_);if(!failure_)failure_=error;}
        catch(...) {rx_security_fatal("Falha de sincronizacao da interrupcao Argon2id");}
    }
    void rethrow() {
        std::exception_ptr error;
        {std::lock_guard<std::mutex> lock(mutex_);error=failure_;}
        if(error)std::rethrow_exception(error);
    }
};
// Worker callbacks request an actual check and wait for its result. Only
// the coordinator accesses the DMA monitor (including sysfs and netlink).
class SliceMonitor {
    std::mutex mutex_;
    std::condition_variable wake_coordinator_, wake_workers_;
    FillCancellation& cancel_;
    size_t generation_=0,finished_=0;
    bool request_=false,stopped_=false;
public:
    explicit SliceMonitor(FillCancellation& cancel):cancel_(cancel){}
    static int callback(void* p) noexcept {
        auto& self=*static_cast<SliceMonitor*>(p);
        try {
            std::unique_lock<std::mutex> lock(self.mutex_);
            if(self.stopped_)return 1;
            const size_t before=self.generation_;
            self.request_=true;
            self.wake_coordinator_.notify_one();
            self.wake_workers_.wait(lock,[&](){return self.stopped_||self.generation_!=before;});
            return self.stopped_?1:0;
        } catch(...) {rx_security_fatal("Falha de sincronizacao da thread Argon2id");}
        return 1;
    }
    void finished() noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        ++finished_;wake_coordinator_.notify_one();
    }
    void stop() noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        stopped_=true;wake_workers_.notify_all();
    }
    void serve(size_t started) {
        std::unique_lock<std::mutex> lock(mutex_);
        while(finished_<started) {
            wake_coordinator_.wait(lock,[&](){return request_||finished_==started;});
            if(!request_)continue;
            request_=false;
            if(cancel_.check())stopped_=true;
            ++generation_;
            wake_workers_.notify_all();
        }
    }
};
class CoordinatorAffinity {
    cpu_set_t previous_{};
    bool pinned_=false;
public:
    explicit CoordinatorAffinity(int cpu){
        if(pthread_getaffinity_np(pthread_self(),sizeof(previous_),&previous_))
            throw std::runtime_error("Nao foi possivel guardar afinidade do coordenador");
        pin_current_thread(cpu);pinned_=true;
    }
    void restore(){
        if(pinned_&&pthread_setaffinity_np(pthread_self(),sizeof(previous_),&previous_))
            throw std::runtime_error("Nao foi possivel restaurar afinidade do coordenador");
        pinned_=false;
    }
    ~CoordinatorAffinity(){
        if(pinned_) (void)pthread_setaffinity_np(pthread_self(),sizeof(previous_),&previous_);
    }
};
class FillCallbackScope {
    argon2_instance_t& inst_;
    int (*previous_)(void*);
    void* context_;
public:
    FillCallbackScope(argon2_instance_t& inst,SliceMonitor& monitor)
        :inst_(inst),previous_(inst.cancel_check),context_(inst.cancel_context) {
        inst_.cancel_check=SliceMonitor::callback;inst_.cancel_context=&monitor;
    }
    ~FillCallbackScope(){inst_.cancel_check=previous_;inst_.cancel_context=context_;}
};
}
// Fixed directed ring: lane L's final block contributes to the first
// block of lane L+1. Sources are tails, destinations are heads, so writes
// cannot change any later source even though the order is deterministic.
void mix_graph_lane(argon2_instance_t& inst,uint32_t pass,uint32_t lane){
    if(inst.graph_profile!=1||!inst.memory||inst.lanes<4||inst.lanes>64||
       lane>=inst.lanes||inst.lane_length<8||pass>=inst.passes||
       uint64_t(inst.lanes)*inst.lane_length!=inst.memory_blocks)
        throw std::invalid_argument("Mistura transversal Argon2id invalida");
    const uint32_t next=(lane+1)%inst.lanes;
    const auto& tail=*rx_matrix_block(&inst,(lane+1)*inst.lane_length-1);
    auto& head=*rx_matrix_block(&inst,next*inst.lane_length);
    constexpr char domain[]="RXC/GRAPH/LANE-MIX/v17";
    rxsecure::Array<uint8_t,sizeof(domain)+12+1024> transcript{};
    rxsecure::Array<uint8_t,1024> mask{};
    std::memcpy(transcript.data(),domain,sizeof(domain));
    unsigned i=sizeof(domain);
    for(uint32_t x:{pass,lane,next})
        for(unsigned b=0;b<4;++b)transcript[i++]=uint8_t(x>>(8*b));
    for(uint64_t word:tail.v)
        for(unsigned b=0;b<8;++b)transcript[i++]=uint8_t(word>>(8*b));
    if(blake2b_long(mask.data(),mask.size(),transcript.data(),transcript.size()))
        throw std::runtime_error("Falha de mistura transversal Argon2id");
    for(unsigned w=0;w<128;++w)
        for(unsigned b=0;b<8;++b)head.v[w]^=uint64_t(mask[8*w+b])<<(8*b);
}
void fill_parallel(argon2_instance_t& inst){
    if(inst.type!=Argon2_id||!inst.memory||!inst.passes||!inst.lanes||inst.lanes>64||
       inst.graph_profile>1||(inst.graph_profile&&(inst.lanes<4||inst.passes<4))||
       uint64_t(inst.lane_length)!=uint64_t(4)*inst.segment_length||!inst.segment_length||
       uint64_t(inst.lanes)*inst.lane_length!=inst.memory_blocks||
       uint64_t(inst.memory_blocks)>std::numeric_limits<size_t>::max()/sizeof(block))
        throw std::invalid_argument("Geometria Argon2id invalida");
    const uint32_t pages=inst.memory_blocks/4;
    if(inst.page_stride&&(pages<2||inst.memory_blocks%4||inst.page_stride>=pages||
       inst.page_shift>=pages||rx_page_gcd(inst.page_stride,pages)!=1))
        throw std::invalid_argument("Permutacao das paginas Argon2id invalida");
    const auto lanes=inst.lanes,passes=inst.passes;
    const size_t matrix_bytes=size_t(inst.memory_blocks)*sizeof(block);
    try {
        std::unique_ptr<rxplatform::DmaWatch> local_monitor;
        Operation* operation=Operation::current();
        if(!operation)local_monitor.reset(new rxplatform::DmaWatch());
        FillCancellation cancel(operation,local_monitor.get());
        cancel.check();cancel.rethrow();
        const auto cpus=physical_cpus(lanes+1);
        CoordinatorAffinity coordinator(cpus[lanes]);
        alu32::require();
        require_indirect_branch_mitigation();
        integrity::Progress progress(passes);
        TrafficPages traffic;
        while(progress.more()) {
            const uint32_t pass=progress.pass();
            for(uint8_t slice=0;slice<4;++slice) {
                progress.before_slice(pass,slice);
                cancel.check();cancel.rethrow();
                integrity::public_work();
                if(pass!=0||slice>=2){
                    traffic.refresh(lanes);
                    ksm::probe_public_page(traffic.data()[0]);
                    cancel.check();cancel.rethrow();
                }
                struct Coverage {
                    argon2_instance_t& i;
                    Coverage(argon2_instance_t& inst,uint64_t* const* ptr):i(inst){i.coverage=ptr;}
                    ~Coverage(){i.coverage=nullptr;}
                } coverage(inst,(pass!=0||slice>=2)?traffic.data():nullptr);
                SliceMonitor monitor(cancel);
                FillCallbackScope callbacks(inst,monitor);
                const WorkerArena worker_arena(inst);
                const auto& worker_record=worker_arena.record();
                std::array<rxsecure::Array<uint8_t,16>,64> canaries{};
                std::array<std::unique_ptr<rxsecure::Thread>,64> workers;
                size_t started=0;
                std::exception_ptr creation_failure;
                try {
                    const auto word=[](){uint32_t n;rx_secure_random(&n,sizeof(n));return n;};
                    const auto order=schedule::lane_order(lanes,word);
                    for(uint32_t slot=0;slot<lanes;++slot) {
                        const uint32_t lane=order[slot];
                        const uint32_t seed=word();
                        argon2_position_t pos{pass,lane,slice,0,seed?seed:1u};
                        auto* token=&canaries[slot];
                        rx_secure_random(token->data(),token->size());
                        workers[started].reset(new rxsecure::Thread([&worker_record,&cpus,&cancel,&monitor,pos,token](){
                            volatile uint8_t canary[16];
                            for(unsigned j=0;j<16;++j)canary[j]=(*token)[j];
                            try {
                                pin_current_thread(cpus[pos.lane]);
                                alu32::require();
                                require_indirect_branch_mitigation();
                                restrict_kdf_worker(); // after pthread setup, before touching the matrix
                                rx_argon2id_fill_segment(&worker_record,pos);
                            } catch(...) {cancel.fail(std::current_exception());}
                            unsigned diff=0;
                            for(unsigned j=0;j<16;++j){diff|=canary[j]^(*token)[j];canary[j]=0;}
                            if(diff){
                                try {throw std::runtime_error("Canario de tarefa Argon2id alterado");}
                                catch(...) {cancel.fail(std::current_exception());}
                            }
                            monitor.finished();
                        }));
                        ++started;
                    }
                } catch(...) {
                    creation_failure=std::current_exception();cancel.fail(creation_failure);
                    monitor.stop(); // let any started worker leave its callback
                }
                if(!creation_failure) {
                    try {monitor.serve(started);}
                    catch(...) {cancel.fail(std::current_exception());monitor.stop();}
                }
                // join() erases each worker's private stack before returning or
                // rethrowing. Matrix erasure must wait for all started workers.
                for(size_t i=0;i<started;++i) {
                    try {workers[i]->join();}
                    catch(...) {cancel.fail(std::current_exception());}
                }
                if(creation_failure)std::rethrow_exception(creation_failure);
                cancel.rethrow();
                if(inst.coverage)ksm::probe_public_page(inst.coverage[0]);
                rx_argon2id_after_slice(&inst,pass,slice);
                progress.after_slice(pass,slice);
                cancel.check();cancel.rethrow();
            }
            // Workers have joined. Mirror two lane tails, traverse the
            // protected memory, and re-check without early mismatch exit.
            const uint32_t last0=inst.lane_length-1,last1=inst.memory_blocks-1;
            rxsecure::Array<uint64_t,256> mirror{};
            std::copy_n(rx_matrix_block(&inst,last0)->v,128,mirror.begin());
            std::copy_n(rx_matrix_block(&inst,last1)->v,128,mirror.begin()+128);
            const volatile uint8_t* addresses=reinterpret_cast<const volatile uint8_t*>(inst.memory);

            for(size_t at=0;at<matrix_bytes;at+=64){
                (void)addresses[at];
                if(!(at%(1024*1024))){cancel.check();cancel.rethrow();}
            }
            uint64_t diff=0;
            const auto* left=rx_matrix_block(&inst,last0);
            const auto* right=rx_matrix_block(&inst,last1);
            for(unsigned i=0;i<128;++i)diff|=(mirror[i]^left->v[i])|(mirror[i+128]^right->v[i]);
            if(diff)integrity::fail();
            if(inst.graph_profile){
                for(uint32_t lane=0;lane<lanes;++lane){
                    cancel.check();cancel.rethrow();
                    mix_graph_lane(inst,pass,lane);
                }
                cancel.check();cancel.rethrow();
            }
            if(operation)operation->check_dram_guards();
            if(idle_shield){
                idle_shield(reinterpret_cast<uint8_t*>(inst.memory),matrix_bytes,[](void* opaque){
                    auto& stop=*static_cast<FillCancellation*>(opaque);
                    stop.check();stop.rethrow();
                },&cancel);
            }
            progress.after_pass();
        }
        progress.finish();
        coordinator.restore();
        if(physical_cpus(lanes+1)!=cpus)
            throw std::runtime_error("Topologia SMT mudou durante o preenchimento Argon2id");
    } catch(...) {
        rx_secure_wipe(inst.memory,matrix_bytes);
        throw;
    }
}
static void store64(uint8_t* p,uint64_t v){for(unsigned i=0;i<8;++i)p[i]=uint8_t(v>>(8*i));}
void derive(const uint8_t* key, size_t key_size, const uint8_t* salt,
             size_t salt_size, uint8_t* out, size_t out_size,
             uint32_t memory, uint32_t passes, uint32_t lanes,
             const uint8_t* secret, size_t secret_size,const rxsecure::Split* split_secret,
             const uint8_t* ad,size_t ad_size) {
    if ((!key && key_size) || !salt || !out || key_size>UINT32_MAX || salt_size<8 ||
        (!secret && secret_size) || secret_size>UINT32_MAX ||
        salt_size>UINT32_MAX || out_size<4 || out_size>UINT32_MAX ||
        (!ad&&ad_size) || ad_size>UINT32_MAX ||
        lanes<1 || lanes>64 || memory<65536 || memory>MEMORY_KIB || passes<4 ||
        (bound && (memory!=MEMORY_KIB||passes!=PASSES||lanes!=bound->lanes||ad_size)))
        throw std::invalid_argument("Parametros Argon2id invalidos");
    check_interruption();
    require_hardened_cpu();
    struct CoordinatorVectorScope {
        int wide;
        ~CoordinatorVectorScope(){rx_argon_vector_clear(wide);}
    } clear_vectors{__builtin_cpu_supports("avx512f")!=0};
    rxsecure::require();
    if(rx_secure_protect(const_cast<uint8_t*>(key),key_size)||
       rx_secure_protect(const_cast<uint8_t*>(salt),salt_size)||
       rx_secure_protect(const_cast<uint8_t*>(secret),secret_size)||
       rx_secure_protect(out,out_size))
        throw std::runtime_error("Protecao obrigatoria das entradas/saida Argon2id falhou");
    require_indirect_branch_mitigation();
    physical_cpus(lanes+1); // Refuse a reader lacking the recorded number of cores before allocation.
    alu32::require(); // Before deriving from credentials; workers probe again after pinning.
    const uint32_t blocks=(memory/(4*lanes))*(4*lanes);
    if (uint64_t(blocks)*sizeof(block)>std::numeric_limits<size_t>::max())
        throw std::invalid_argument("Memoria Argon2id excede a arquitetura");
    Matrix mem(size_t(blocks)*sizeof(block));
    argon2_context ctx{};
    rxsecure::Guard context_guard(&ctx,sizeof(ctx));
    ctx.outlen=uint32_t(out_size);
    ctx.pwd=const_cast<uint8_t*>(key); ctx.pwdlen=uint32_t(key_size);
    ctx.salt=const_cast<uint8_t*>(salt); ctx.saltlen=uint32_t(salt_size);
    ctx.t_cost=passes; ctx.m_cost=memory; ctx.lanes=lanes; ctx.threads=lanes;
    ctx.secret=const_cast<uint8_t*>(secret); ctx.secretlen=uint32_t(secret_size);
    ctx.ad=const_cast<uint8_t*>(bound?bound->header:ad);
    ctx.adlen=uint32_t(bound?bound->header_size:ad_size);
    ctx.version=ARGON2_VERSION_13;
    argon2_instance_t inst{};
    inst.memory=static_cast<block*>(mem.data()); inst.version=ctx.version; inst.passes=passes;
    inst.memory_blocks=blocks; inst.segment_length=blocks/(lanes*4);
    inst.lane_length=inst.segment_length*4; inst.lanes=lanes;
    inst.threads=lanes; inst.type=Argon2_id; inst.impl=rx_argon2id_fill_segment;
    inst.graph_profile=bound&&bound->graph;
    // Keep the lease and its DMA firewall unchanged. Lay out standalone
    // matrix pages in a random bijection known only to this instance.
    const uint32_t pages=blocks/4;
    const uint32_t lower=pages/4,span=pages/2;
    for(unsigned attempt=0;attempt<128&&!inst.page_stride;++attempt){
        uint32_t layout[2];rx_secure_random(layout,sizeof(layout));
        const uint32_t stride=lower+layout[0]%span;
        if(rx_page_gcd(stride,pages)==1){
            inst.page_stride=stride;
            inst.page_shift=layout[1]%pages;
        }
    }
    if(!inst.page_stride)throw std::runtime_error("Permutacao fisica da matriz indisponivel");
    auto* const operation=Operation::current();
    if(!operation)throw std::runtime_error("Reserva de integridade DRAM indisponivel");
    const auto check=[&](){check_interruption();operation->check_dma();};
    operation->check_dram_guards();
    const auto derive_once=[&](uint8_t* candidate){
        ctx.out=candidate;
        rxsecure::Array<uint8_t,72> seed;
        initial_digest(seed.data(),ctx,Argon2_id,split_secret);
        prefill_noise(inst);
        inst.context_ptr=&ctx;rxa2_fill_first_blocks(seed.data(),&inst);
        fill_parallel(inst);
        block last{};
        rxsecure::Guard last_guard(&last,sizeof(last));
        for(uint32_t lane=0;lane<lanes;++lane)
            for(size_t i=0;i<128;++i){
                last.v[i]^=rx_matrix_block(&inst,(lane+1)*inst.lane_length-1)->v[i];
                if(inst.graph_profile)last.v[i]^=rx_matrix_block(&inst,lane*inst.lane_length)->v[i];
            }
        uint8_t bytes[1024];
        rxsecure::Guard bytes_guard(bytes,sizeof(bytes));
        for(size_t i=0;i<128;++i)store64(bytes+8*i,last.v[i]);
        check();
        if(bound&&bound->gpu_stream29){
            gpu_stream::Workspace walk{};
            rxsecure::Guard walk_guard(&walk,sizeof(walk));
            gpu_stream::walk(bytes,inst.memory_blocks,lanes,walk,
                [&](uint32_t j,uint8_t* dst){
                    const auto* b=rx_matrix_block(&inst,j);
                    for(size_t i=0;i<128;++i)store64(dst+8*i,b->v[i]);
                },
                [](uint8_t* result,const uint8_t* data,size_t n){
                    if(blake2b(result,gpu_stream::state_bytes,data,n,nullptr,0))integrity::fail();
                },check);
            uint8_t extended[1024+gpu_stream::state_bytes];
            rxsecure::Guard extend_guard(extended,sizeof(extended));
            std::copy_n(bytes,sizeof(bytes),extended);
            std::copy(walk.state.begin(),walk.state.end(),extended+sizeof(bytes));
            if(blake2b_long(candidate,out_size,extended,sizeof(extended)))integrity::fail();
        }else if(blake2b_long(candidate,out_size,bytes,sizeof(bytes)))integrity::fail();
        check();
    };
    integrity::verify(static_cast<uint8_t*>(mem.data()),size_t(blocks)*sizeof(block),
                      out,out_size,check,derive_once,!operation->ecc_reported());
}

void hash(const char* domain,const void* input,size_t n,void* out,size_t len){
    derive(static_cast<const uint8_t*>(input),n,reinterpret_cast<const uint8_t*>(domain),std::strlen(domain),static_cast<uint8_t*>(out),len);
}
void keyed_hash(const char* domain,const void* input,size_t n,const void* key,size_t keylen,void* out,size_t len){
    derive(static_cast<const uint8_t*>(input),n,reinterpret_cast<const uint8_t*>(domain),std::strlen(domain),static_cast<uint8_t*>(out),len,MEMORY_KIB,PASSES,effective_lanes(),static_cast<const uint8_t*>(key),keylen);
}
void keyed_hash_split(const char* domain,const void* input,size_t n,const rxsecure::Split& key,void* out,size_t len){
    derive(static_cast<const uint8_t*>(input),n,reinterpret_cast<const uint8_t*>(domain),std::strlen(domain),static_cast<uint8_t*>(out),len,MEMORY_KIB,PASSES,effective_lanes(),nullptr,0,&key);
}
}
