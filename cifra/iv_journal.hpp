// Local durable IV allocation, CLI only. New integration code: BSD-3-Clause.
#pragma once
#include "cifra.hpp"
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <functional>
#include <stdexcept>
#include <string>
#include <thread>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace cifra {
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
    check();
    const Bytes identity=assignment.serialize();
    if(path.empty())throw std::invalid_argument("Informe o arquivo de estado dos IVs");
    const uint8_t magic[]={'R','X','I','V','L','G','1','1'};
    int raw=::open(path.c_str(),O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(raw<0&&errno==ENOENT){
        // Publish only a complete header, so simultaneous first users cannot
        // observe a zero-length journal. Never replace an existing pathname.
        check();
        std::string pattern=path+".tmp.XXXXXX";
        std::vector<char> name(pattern.begin(),pattern.end());name.push_back(0);
        int stage=::mkstemp(name.data());
        if(stage<0)throw std::runtime_error("Falha ao preparar estado dos IVs");
        try{
            size_t done=0;
            while(done<sizeof(magic)){check();ssize_t n=::write(stage,magic+done,sizeof(magic)-done);
                if(n<0&&errno==EINTR)continue;
                if(n<=0)throw std::runtime_error("Falha ao criar cabecalho dos IVs");done+=size_t(n);}
            if(::fsync(stage))throw std::runtime_error("Falha ao sincronizar cabecalho dos IVs");
            check();
            if(::link(name.data(),path.c_str())&&errno!=EEXIST)throw std::runtime_error("Falha ao publicar estado dos IVs");
            ::close(stage);stage=-1;::unlink(name.data());
        }catch(...){if(stage>=0)::close(stage);::unlink(name.data());throw;}
        raw=::open(path.c_str(),O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    }
    if(raw<0)throw std::runtime_error("Nao foi possivel abrir o estado dos IVs");
    struct File {int fd;~File(){::close(fd);}} file{raw};
    check();
    struct stat st{};
    if(::fstat(raw,&st)||!S_ISREG(st.st_mode))
        throw std::runtime_error("Estado dos IVs deve ser arquivo regular");
    for(;;){
        check();
        if(::flock(raw,LOCK_EX|LOCK_NB)==0)break;
        const int error=errno;
        if(error!=EINTR&&error!=EWOULDBLOCK&&error!=EAGAIN)
            throw std::runtime_error("Falha ao bloquear estado dos IVs");
        check();
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    check();
    if(::fstat(raw,&st))throw std::runtime_error("Falha ao ler estado dos IVs");
    auto write_at=[&](const uint8_t* data,size_t size,off_t at){
        size_t done=0;
        while(done<size){
            check();
            const size_t chunk=std::min(size-done,size_t(65536));
            ssize_t n=::pwrite(raw,data+done,chunk,at+off_t(done));
            if(n<0&&errno==EINTR)continue;
            if(n<=0)throw std::runtime_error("Falha ao reservar IV; preserve o estado para diagnostico");
            done+=size_t(n);
        }
    };
    constexpr size_t RECORD=IV_ASSIGNMENT_SIZE+4,LIMIT=64*1024*1024;
    if(st.st_size<8||uint64_t(st.st_size)>LIMIT||(st.st_size-8)%RECORD)
        throw std::runtime_error("Estado dos IVs truncado ou invalido; nao reinicie os contadores");
    Bytes data(size_t(st.st_size));size_t done=0;
    while(done<data.size()){
        check();
        const size_t chunk=std::min(data.size()-done,size_t(65536));
        ssize_t n=::pread(raw,data.data()+done,chunk,off_t(done));
        if(n<0&&errno==EINTR)continue;
        if(n<=0)throw std::runtime_error("Falha ao ler estado dos IVs");done+=size_t(n);
    }
    check();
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
    if(next>UINT32_MAX)throw std::runtime_error("Contador diario esgotado; atribua um novo IV central");
    if(data.size()+RECORD>LIMIT)throw std::runtime_error("Estado dos IVs atingiu o limite; arquive e renove a raiz diaria");
    Bytes record=identity;for(unsigned i=0;i<4;++i)record.push_back(uint8_t(next>>(8*i)));
    write_at(record.data(),record.size(),st.st_size);
    // Commit a complete append before the next cancellation check. Never
    // truncate on errors: a partial append poisons the journal, fail closed.
    if(::fsync(raw))throw std::runtime_error("Reserva do IV nao sincronizada; nenhuma criptografia iniciada");
    auto slash=path.find_last_of('/');
    std::string directory=slash==std::string::npos?".":slash==0?"/":path.substr(0,slash);
    int dfd=::open(directory.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(dfd<0)throw std::runtime_error("Falha ao abrir diretorio do estado dos IVs");
    File dir{dfd};if(::fsync(dfd))throw std::runtime_error("Falha ao sincronizar diretorio dos IVs");
    check();
    return uint32_t(next);
}
}
