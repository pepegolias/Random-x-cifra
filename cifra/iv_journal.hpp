// Local durable IV allocation, CLI only. New integration code: BSD-3-Clause.
#pragma once
#include "cifra.hpp"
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
// A committed reservation is never rolled back on observer failure. The CLI
// passes its DMA/cancellation observer; older library callers remain supported.
// Checks bound cooperative work and lock waits, not kernel/filesystem latency.
inline uint32_t reserve_sequence(const std::string& path,const IvAssignment& assignment,
                                 const JournalCheck& observer = JournalCheck{}){
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(30);
    const auto check=[&](){
        if(observer)observer();
        if(std::chrono::steady_clock::now()>=deadline)
            throw std::runtime_error("Tempo limite no estado dos IVs; preserve o diario");
    };
    using iv_journal_detail::File;
    using iv_journal_detail::observed;
    check();
    const Bytes identity=assignment.serialize();check();
    if(path.empty())throw std::invalid_argument("Informe o arquivo de estado dos IVs");
    const uint8_t magic[]={'R','X','I','V','L','G','1','1'};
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
        while(done<sizeof(magic)){
            ssize_t n=observed(check,[&](){return ::write(stage.fd,magic+done,sizeof(magic)-done);});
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
    if(observed(check,[&](){return ::fstat(raw,&st);}))
        throw std::runtime_error("Falha ao ler estado dos IVs");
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
    constexpr size_t RECORD=IV_ASSIGNMENT_SIZE+4,LIMIT=64*1024*1024,READ_CHUNK=64*1024;
    if(st.st_size<8||uint64_t(st.st_size)>LIMIT||(st.st_size-8)%RECORD)
        throw std::runtime_error("Estado dos IVs truncado ou invalido; nao reinicie os contadores");
    check();Bytes data(size_t(st.st_size));check();size_t done=0;
    while(done<data.size()){
        size_t count=std::min(READ_CHUNK,data.size()-done);
        ssize_t n=observed(check,[&](){return ::pread(raw,data.data()+done,count,off_t(done));});
        if(n<0&&errno==EINTR)continue;
        if(n<=0)throw std::runtime_error("Falha ao ler estado dos IVs");
        done+=size_t(n);
    }
    if(!equal(data.data(),magic,8))throw std::runtime_error("Formato do estado dos IVs invalido");
    uint64_t next=0;
    for(size_t pos=8;pos<data.size();pos+=RECORD){
        check();
        Bytes record(data.begin()+pos,data.begin()+pos+IV_ASSIGNMENT_SIZE);IvAssignment::parse(record);
        if(!equal(record.data(),identity.data(),IV_ASSIGNMENT_SIZE))continue;
        const auto p=data.data()+pos+IV_ASSIGNMENT_SIZE;
        uint32_t used=uint32_t(p[0])|uint32_t(p[1])<<8|uint32_t(p[2])<<16|uint32_t(p[3])<<24;
        if(uint64_t(used)!=next)throw std::runtime_error("Sequencia de IVs adulterada; nao reutilize este estado");
        next=uint64_t(used)+1;
    }
    check();
    if(next>UINT32_MAX)throw std::runtime_error("Contador diario esgotado; atribua um novo IV central");
    if(data.size()+RECORD>LIMIT)throw std::runtime_error("Estado dos IVs atingiu o limite; arquive e renove a raiz diaria");
    Bytes record=identity;for(unsigned i=0;i<4;++i)record.push_back(uint8_t(next>>(8*i)));
    // Cancellation after append may burn a sequence. Never roll it back:
    // durable reservations must not become reusable after an interrupted seal.
    auto slash=path.find_last_of('/');
    std::string directory=slash==std::string::npos?".":slash==0?"/":path.substr(0,slash);
    check();File dir(::open(directory.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC));check();
    if(dir.fd<0)throw std::runtime_error("Falha ao abrir diretorio do estado dos IVs");
    write_at(record.data(),record.size(),st.st_size);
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
