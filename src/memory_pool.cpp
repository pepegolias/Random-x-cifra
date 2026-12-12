#include "memory_pool.hpp"
#include "argon2_dram.hpp"
#include "secure_memory.hpp"
#include "platform_dma.hpp"
#include "dma_watch.hpp"
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <deque>
#include <fstream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>

namespace rxargon {
namespace {
thread_local Operation* active=nullptr;
std::mutex queue_mutex;
std::deque<const void*> waiters;
bool occupied=false;
constexpr unsigned WAIT_SECONDS=60,MAX_WAITERS=64;
uint64_t number(const std::string& s) {
    if(s.empty())throw std::runtime_error("Limite de memoria ausente");
    uint64_t v=0;
    for(char c:s){if(c<'0'||c>'9'||v>(UINT64_MAX-uint64_t(c-'0'))/10)
        throw std::runtime_error("Limite de memoria invalido");v=v*10+uint64_t(c-'0');}
    return v;
}
uint64_t read_limit(const std::string& path) {
    std::ifstream in(path);std::string s;
    if(!(in>>s))throw std::runtime_error("cgroup v2 de memoria indisponivel; admissao recusada");
    return s=="max"?UINT64_MAX:number(s);
}
bool check_budget() {
    uint64_t total=0,available=0;std::ifstream mem("/proc/meminfo");std::string line;
    while(std::getline(mem,line)) {
        auto value=[&](){auto begin=line.find_first_of("0123456789");auto end=line.find(' ',begin);
            return number(line.substr(begin,end-begin))*1024;};
        if(line.compare(0,9,"MemTotal:")==0)total=value();
        if(line.compare(0,13,"MemAvailable:")==0)available=value();
    }
    struct rlimit locked{};
    if(getrlimit(RLIMIT_MEMLOCK,&locked))throw std::runtime_error("RLIMIT_MEMLOCK indisponivel");
    if(!within_budget(total,UINT64_MAX,UINT64_MAX,0,locked.rlim_cur))
        throw std::runtime_error("Admissao recusada: requer 2 GiB de MEMLOCK dentro de 70% da RAM");
    bool ready=available>=OPERATION_BUDGET;
    std::ifstream groups("/proc/self/cgroup");std::string relative;
    while(std::getline(groups,line))if(line.compare(0,3,"0::")==0)relative=line.substr(3);
    if(relative.empty()||relative[0]!='/'||relative.find("..")!=std::string::npos)
        throw std::runtime_error("Admissao exige cgroup v2 visivel");
    std::string path="/sys/fs/cgroup"+(relative=="/"?"":relative);
    for(;;) {
        struct stat st{};
        if(::stat((path+"/memory.current").c_str(),&st)==0) {
            uint64_t cap=std::min(read_limit(path+"/memory.max"),read_limit(path+"/memory.high"));
            uint64_t used=read_limit(path+"/memory.current");
            if(!within_budget(total,UINT64_MAX,cap,0,locked.rlim_cur))
                throw std::runtime_error("Admissao recusada pelo teto do cgroup");
            ready &= within_budget(total,available,cap,used,locked.rlim_cur);
        }else if(path!="/sys/fs/cgroup")throw std::runtime_error("cgroup do processo nao visivel");
        if(path=="/sys/fs/cgroup")break;
        path=path.substr(0,path.find_last_of('/'));
    }
    return ready;
}
void pause() {
    uint8_t jitter=0;rx_secure_random(&jitter,1);
    std::this_thread::sleep_for(std::chrono::milliseconds(250+(jitter&31)));
}
void leave_queue(const void* id) {
    std::lock_guard<std::mutex> lock(queue_mutex);
    auto i=std::find(waiters.begin(),waiters.end(),id);if(i!=waiters.end())waiters.erase(i);
}
}
bool within_budget(uint64_t physical,uint64_t available,uint64_t cap,uint64_t current,uint64_t memlock) {
    const uint64_t need=OPERATION_BUDGET;
    uint64_t ceiling=(physical/10)*7;
    if(cap!=UINT64_MAX)ceiling=std::min(ceiling,(cap/10)*7);
    return physical>0 && need<=ceiling && available>=need && memlock>=need &&
           (cap==UINT64_MAX || (current<=ceiling && need<=ceiling-current));
}
bool detail::PoolLoan::borrow(size_t bytes) noexcept {
    if (outstanding() || !bytes || bytes > POOL_BYTES) return false;
    bytes_ = bytes;
    return true;
}
bool detail::PoolLoan::give_back(void* pool, void* returned, size_t bytes,size_t trailing) noexcept {
    if (!outstanding() || !pool || returned != pool || bytes != bytes_ || trailing>4096) return false;
    rx_secure_wipe(pool, bytes_+trailing);
    bytes_ = 0;
    return true;
}
Operation* Operation::current(){return active;}
Operation::Operation() {
    if(active)return;
    int dma_status = rx_dma_preflight();
    if(dma_status) throw std::runtime_error(rx_dma_error_message(dma_status));
    // Subscribe before the final admission snapshot. This observer is polled
    // during admission and borrowing; it does not yet cover every KDF slice.
    monitor_.reset(new rxplatform::DmaWatch());
    monitor_->check();
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(WAIT_SECONDS);
    {
        std::lock_guard<std::mutex> lock(queue_mutex);
        if(waiters.size()>=MAX_WAITERS)throw std::runtime_error("Fila de memoria cheia");
        waiters.push_back(this);
    }
    try {
        for(;;) {
            monitor_->check();
            {
                std::lock_guard<std::mutex> lock(queue_mutex);
                if(!occupied&&waiters.front()==this){occupied=true;owner_=true;waiters.pop_front();break;}
            }
            if(std::chrono::steady_clock::now()>=deadline)throw std::runtime_error("Tempo limite na fila de memoria");
            pause();
        }
        const std::string path="/tmp/rxc11-pool-"+std::to_string(getuid())+".lock";
        lock_=::open(path.c_str(),O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600);
        struct stat st{};
        if(lock_<0||fstat(lock_,&st)||!S_ISREG(st.st_mode)||st.st_uid!=getuid()||
           (st.st_mode&0777)!=0600||st.st_nlink!=1)throw std::runtime_error("Lock do pool invalido");
        while(::flock(lock_,LOCK_EX|LOCK_NB)) {
            const int lock_error = errno;
            monitor_->check();
            if(lock_error!=EWOULDBLOCK&&lock_error!=EINTR)throw std::runtime_error("Falha no lock do pool");
            if(std::chrono::steady_clock::now()>=deadline)throw std::runtime_error("Tempo limite no pool por UID");
            pause();
        }
        while(!check_budget()) {
            monitor_->check();
            if(std::chrono::steady_clock::now()>=deadline)
                throw std::runtime_error("Tempo limite aguardando memoria disponivel");
            pause();
        }
        // Re-read after waiting: the admission snapshot must not be cached.
        // The subscription predates this snapshot; drain queued changes before
        // and after allocation. Full computation/CLI coverage remains pending.
        dma_status = rx_dma_preflight();
        if(dma_status) throw std::runtime_error(rx_dma_error_message(dma_status));
        monitor_->check();
        reservation_=rx_dma_reservation_acquire(POOL_RESERVATION_BYTES);
        if (!reservation_) throw std::runtime_error(
            "Reserva DMA R3 indisponivel: kernel sem provedor protegido ou orcamento insuficiente; sem fallback");
        auto* base=static_cast<uint8_t*>(reservation_);
        pool_=base+dram::GuardBytes;
        dram::seed_guard(base,dram::Top);
        dram::seed_guard(base+POOL_RESERVATION_BYTES-dram::GuardBytes,dram::Bottom);
        check_dram_guards();
        ecc_=dram::ecc_reported_active();
        monitor_->check();
        active=this;
    }catch(...) {
        if(reservation_){rx_dma_reservation_release(reservation_, POOL_RESERVATION_BYTES);reservation_=pool_=nullptr;}
        leave_queue(this);if(lock_>=0)::close(lock_);
        if(owner_){std::lock_guard<std::mutex> lock(queue_mutex);occupied=false;}
        throw;
    }
}
Operation::~Operation() {
    if(!owner_)return;
    if(loan_.outstanding())rx_security_fatal("Matriz ainda emprestada ao encerrar o pool");
    rx_dma_reservation_release(reservation_, POOL_RESERVATION_BYTES);active=nullptr;::close(lock_);
    std::lock_guard<std::mutex> lock(queue_mutex);occupied=false;
}
void Operation::check_dram_guards() const{
    if(!reservation_)throw std::runtime_error("Reserva DRAM ausente");
    auto* base=static_cast<const uint8_t*>(reservation_);
    const bool head=dram::guard_intact(base,dram::Top);
    const bool tail=dram::guard_intact(base+POOL_RESERVATION_BYTES-dram::GuardBytes,dram::Bottom);
    if(!(head&tail))throw std::runtime_error("Sentinela da matriz Argon2id alterada");
}
void Operation::check_dma() {
    std::lock_guard<std::mutex> lock(monitor_mutex_);
    if(!monitor_)throw std::runtime_error("Monitor DMA ativo ausente");
    monitor_->check();
}
void Operation::check_current_dma() {
    if(!active)throw std::runtime_error("Monitor DMA ativo ausente");
    active->check_dma();
}
void* Operation::borrow(size_t bytes) {
    if(!active || active->loan_.outstanding() || bytes>POOL_BYTES || !bytes)
        throw std::runtime_error("Pedido fora do pool Argon2id");
    check_current_dma();
    active->check_dram_guards();
    if (!active->loan_.borrow(bytes)) rx_security_fatal("Emprestimo de matriz invalido");
    return active->pool_;
}
void Operation::give_back(void* p,size_t bytes,size_t trailing) noexcept {
    if(!active || !active->loan_.give_back(active->pool_, p, bytes,trailing))
        rx_security_fatal("Devolucao de matriz invalida");
}
Matrix::Matrix(size_t n):n_(n){
    uint8_t draw=0;rx_secure_random(&draw,1);
    offset_=size_t(1+(draw&7u))*64;
    base_=scope_.borrow(n);
    p_=static_cast<uint8_t*>(base_)+offset_;
}
Matrix::~Matrix(){scope_.give_back(base_,n_,offset_);}

}
