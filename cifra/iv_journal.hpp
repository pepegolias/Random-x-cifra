// Local durable IV allocation, CLI only. New integration code: BSD-3-Clause.
#pragma once
#include "cifra.hpp"
#include "crypto_runtime.hpp"
#include "pending_file.hpp"
#include <openssl/evp.h>
#include <array>
#include <map>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <exception>
#include <functional>
#include <cstring>
#include <stdexcept>
#include <string>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace cifra {
namespace iv_journal_detail {
constexpr uint8_t MAGIC[]={'R','X','I','V','L','G','1','2'};
constexpr uint8_t LEGACY_MAGIC[]={'R','X','I','V','L','G','1','1'};
using Digest=std::array<uint8_t,32>;
constexpr size_t RECORD=32+4, LEGACY_RECORD=IV_ASSIGNMENT_SIZE+4;
constexpr size_t LIMIT=64*1024*1024, READ_CHUNK=64*1024;
inline Digest digest(const Bytes& identity) {
    crypto::require();
    Digest result{};unsigned n=0;
    if(EVP_Digest(identity.data(),identity.size(),result.data(),&n,EVP_sha256(),nullptr)!=1||n!=result.size())
        throw std::runtime_error("SHA-256 do diario de IVs indisponivel");
    return result;
}
inline uint32_t sequence_at(const uint8_t* p) {
    return uint32_t(p[0])|uint32_t(p[1])<<8|uint32_t(p[2])<<16|uint32_t(p[3])<<24;
}
inline std::string parent_directory(const std::string& path) {
    const auto slash=path.find_last_of('/');
    return slash==std::string::npos?".":slash==0?"/":path.substr(0,slash);
}
struct File {
    int fd;
    explicit File(int value) : fd(value) {}
    ~File(){if(fd>=0)::close(fd);}
    File(const File&)=delete;
    File& operator=(const File&)=delete;
};
// Only for calls that do not transfer resource ownership. A newly opened fd
// must enter an RAII owner before a callback can throw.
template<class Check,class Call>
auto observed(Check& check,Call call)->decltype(call()) {
    check();
    auto result=call();const int saved=errno;
    check();errno=saved;
    return result;
}
}

using JournalCheck = std::function<void()>;
namespace iv_journal_detail {
inline JournalCheck journal_check(const JournalCheck& observer) {
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(30);
    return [&observer,deadline](){
        if(observer)observer();
        if(std::chrono::steady_clock::now()>=deadline)
            throw std::runtime_error("Tempo limite no estado dos IVs; preserve o diario");
    };
}

template<class Check>
void lock_journal(int raw,Check& check) {
    struct stat st{};
    if(observed(check,[&](){return ::fstat(raw,&st);})||!S_ISREG(st.st_mode))
        throw std::runtime_error("Estado dos IVs deve ser arquivo regular");
    for(;;){
        if(!observed(check,[&](){return ::flock(raw,LOCK_EX|LOCK_NB);}))break;
        const int error=errno;
        if(error==EINTR)continue;
        if(error!=EWOULDBLOCK&&error!=EAGAIN)
            throw std::runtime_error("Falha ao bloquear estado dos IVs");
        // Recheck the cooperative deadline between lock attempts.
        const struct timespec pause={0,50000000};
        if(observed(check,[&](){return ::nanosleep(&pause,nullptr);})&&errno!=EINTR)
            throw std::runtime_error("Falha ao aguardar estado dos IVs");
    }
}

template<class Check>
Bytes read_journal(int raw,Check& check) {
    struct stat st{};
    if(observed(check,[&](){return ::fstat(raw,&st);}))
        throw std::runtime_error("Falha ao ler estado dos IVs");
    if(st.st_size<8||uint64_t(st.st_size)>LIMIT)
        throw std::runtime_error("Tamanho do estado dos IVs invalido; nao reinicie os contadores");
    check();Bytes data(size_t(st.st_size));check();size_t done=0;
    while(done<data.size()){
        size_t count=std::min(READ_CHUNK,data.size()-done);
        ssize_t n=observed(check,[&](){return ::pread(raw,data.data()+done,count,off_t(done));});
        if(n<0&&errno==EINTR)continue;
        if(n<=0)throw std::runtime_error("Falha ao ler estado dos IVs");
        done+=size_t(n);
    }
    return data;
}
inline void validate_layout(const Bytes& data,const uint8_t (&magic)[8],size_t record) {
    if(!equal(data.data(),magic,8)||(data.size()-8)%record)
        throw std::runtime_error("Estado dos IVs truncado ou invalido; nao reinicie os contadores");
}
}

// Offline cutover only: stop all writers before migrating and use only the
// new path afterward. The old file stays unchanged for recovery.
inline void migrate_iv_journal(const std::string& old_path,const std::string& new_path,
                               const JournalCheck& observer=JournalCheck{}) {
    using namespace iv_journal_detail;
    const auto check=journal_check(observer);
    if(old_path.empty()||new_path.empty()||old_path==new_path)
        throw std::invalid_argument("Use caminhos distintos para migrar o diario dos IVs");
    check();
    File source(::open(old_path.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
    check();
    if(source.fd<0)throw std::runtime_error("Nao foi possivel abrir o diario legado");
    lock_journal(source.fd,check);
    const Bytes old=read_journal(source.fd,check);
    validate_layout(old,LEGACY_MAGIC,LEGACY_RECORD);
    Bytes migrated(std::begin(MAGIC),std::end(MAGIC));
    migrated.reserve(sizeof(MAGIC)+(old.size()-8)/LEGACY_RECORD*RECORD);
    std::map<Digest,uint64_t> next;
    for(size_t pos=8;pos<old.size();pos+=LEGACY_RECORD) {
        check();
        const uint8_t* p=old.data()+pos;
        Bytes identity(p,p+IV_ASSIGNMENT_SIZE);
        (void)IvAssignment::parse(identity);
        const Digest id=digest(identity);
        const uint32_t used=sequence_at(p+IV_ASSIGNMENT_SIZE);
        auto& expected=next[id];
        if(used!=expected)throw std::runtime_error("Sequencia de IVs adulterada; migracao recusada");
        ++expected;
        migrated.insert(migrated.end(),id.begin(),id.end());
        migrated.insert(migrated.end(),p+IV_ASSIGNMENT_SIZE,p+LEGACY_RECORD);
    }
    check();
    File dir(::open(parent_directory(new_path).c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC));
    check();
    if(dir.fd<0)throw std::runtime_error("Falha ao abrir diretorio do novo estado dos IVs");
    output::PendingFile pending(new_path,migrated.data(),migrated.size(),check);
    pending.publish();
    if(::fsync(dir.fd))throw std::runtime_error("Falha ao sincronizar diretorio dos IVs");
    pending.retain();
}

// A committed reservation is never rolled back on observer failure. The CLI
// passes its DMA/cancellation observer; older library callers remain supported.
// Checks bound cooperative work and lock waits, not kernel/filesystem latency.
inline uint32_t reserve_sequence(const std::string& path,const IvAssignment& assignment,
                                 const JournalCheck& observer = JournalCheck{}){
    using namespace iv_journal_detail;
    const auto check=journal_check(observer);
    check();
    const Digest identity=digest(assignment.serialize());check();
    if(path.empty())throw std::invalid_argument("Informe o arquivo de estado dos IVs");
    check();
    File file(::open(path.c_str(),O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
    int open_error=errno;check();
    if(file.fd<0&&open_error==ENOENT){
        // Publish only a complete header. Never replace an existing pathname.
        std::string pattern=path+".tmp.XXXXXX";
        std::vector<char> name(pattern.begin(),pattern.end());name.push_back(0);
        struct Temporary {
            const char* path;bool created;
            ~Temporary(){if(created)::unlink(path);}
        } temporary{name.data(),false};
        check();
        File stage(::mkstemp(name.data()));
        temporary.created=stage.fd>=0;
        check();
        if(stage.fd<0)throw std::runtime_error("Falha ao preparar estado dos IVs");
        size_t done=0;
        while(done<sizeof(MAGIC)){
            ssize_t n=observed(check,[&](){return ::write(stage.fd,MAGIC+done,sizeof(MAGIC)-done);});
            if(n<0&&errno==EINTR)continue;
            if(n<=0)throw std::runtime_error("Falha ao criar cabecalho dos IVs");
            done+=size_t(n);
        }
        if(observed(check,[&](){return ::fsync(stage.fd);}))
            throw std::runtime_error("Falha ao sincronizar cabecalho dos IVs");
        if(observed(check,[&](){return ::link(name.data(),path.c_str());})&&errno!=EEXIST)
            throw std::runtime_error("Falha ao publicar estado dos IVs");
        check();
        // Linux releases the descriptor even on close errors; do not retry it.
        int owned=stage.fd;stage.fd=-1;
        int closed=::close(owned);check();
        if(closed)throw std::runtime_error("Falha ao fechar cabecalho dos IVs");
        if(observed(check,[&](){return ::unlink(name.data());}))
            throw std::runtime_error("Falha ao remover nome temporario dos IVs");
        temporary.created=false;
        check();
        file.fd=::open(path.c_str(),O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        check();
    }
    if(file.fd<0)throw std::runtime_error("Nao foi possivel abrir o estado dos IVs");
    const int raw=file.fd;
    lock_journal(raw,check);
    Bytes data=read_journal(raw,check);
    if(equal(data.data(),LEGACY_MAGIC,sizeof(LEGACY_MAGIC)))
        throw std::runtime_error("Diario legado: use iv-journal-migrate; nao reinicie os contadores");
    validate_layout(data,MAGIC,RECORD);
    auto write_at=[&](const uint8_t* data,size_t size,off_t at){
        size_t done=0;
        while(done<size){
            check();
            ssize_t n=::pwrite(raw,data+done,size-done,at+off_t(done));
            if(n<0&&errno==EINTR)continue;
            if(n<=0)throw std::runtime_error("Falha ao reservar IV; preserve o estado para diagnostico");
            done+=size_t(n);
        }
    };
    uint64_t next=0;
    for(size_t pos=8;pos<data.size();pos+=RECORD){
        check();
        if(!equal(data.data()+pos,identity.data(),identity.size()))continue;
        const uint32_t used=sequence_at(data.data()+pos+identity.size());
        if(uint64_t(used)!=next)throw std::runtime_error("Sequencia de IVs adulterada; nao reutilize este estado");
        next=uint64_t(used)+1;
    }
    check();
    if(next>UINT32_MAX)throw std::runtime_error("Contador diario esgotado; atribua um novo IV central");
    if(data.size()+RECORD>LIMIT)throw std::runtime_error("Estado dos IVs atingiu o limite; arquive e renove a raiz diaria");
    Bytes record(identity.begin(),identity.end());for(unsigned i=0;i<4;++i)record.push_back(uint8_t(next>>(8*i)));
    // Cancellation after append may burn a sequence. Never roll it back:
    // durable reservations must not become reusable after an interrupted seal.
    const std::string directory=parent_directory(path);
    check();File dir(::open(directory.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC));check();
    if(dir.fd<0)throw std::runtime_error("Falha ao abrir diretorio do estado dos IVs");
    write_at(record.data(),record.size(),off_t(data.size()));
    // If cancellation follows a complete append, synchronize both objects
    // before reporting it. A partial append remains detectable on reopen.
    std::exception_ptr cancelled;
    const auto observe_commit = [&](){
        try { check(); }
        catch (...) {
            if (!cancelled) cancelled = std::current_exception();
        }
    };
    observe_commit();
    if (::fsync(raw))
        throw std::runtime_error("Reserva do IV nao sincronizada; nenhuma criptografia iniciada");
    observe_commit();
    if (::fsync(dir.fd))
        throw std::runtime_error("Falha ao sincronizar diretorio dos IVs");
    observe_commit();
    if (cancelled) std::rethrow_exception(cancelled);
    return uint32_t(next);
}
}
