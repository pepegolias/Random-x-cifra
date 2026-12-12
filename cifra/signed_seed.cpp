#include "signed_seed.hpp"
#include "crypto_runtime.hpp"
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <openssl/evp.h>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace cifra { namespace signed_seed {
namespace {
constexpr char REQUEST_MAGIC[] = "RXSREQ01";
constexpr char RESPONSE_MAGIC[] = "RXSRSP01";
constexpr char KEY_FILE[] = "/etc/randomx-cifra/seed-ed25519.pub";
constexpr char SOCKET_PATH[] = "/run/randomx-cifra/seed.sock";
using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;

[[noreturn]] void refused(const char* reason) { throw std::runtime_error(reason); }

struct Fd {
    int value;
    explicit Fd(int fd):value(fd){}
    ~Fd() { if (value >= 0) close(value); }
    Fd(const Fd&)=delete;
    Fd& operator=(const Fd&)=delete;
};
template<class T> bool all(const T& value,uint8_t byte) {
    return std::all_of(value.begin(),value.end(),[byte](uint8_t v){return v==byte;});
}
void alive(Deadline until) {
    if(Clock::now()>=until) refused("Seed assinada: prazo esgotado");
}
void wait_for(int fd,short events,Deadline until) {
    for (;;) {
        const auto remaining=until-Clock::now();
        if(remaining<=Clock::duration::zero())refused("Seed assinada: prazo esgotado");
        const auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
        const int timeout=ms.count()>=INT_MAX ? INT_MAX : static_cast<int>(ms.count()+1);
        pollfd p{fd,events,0};
        const int n=poll(&p,1,timeout);
        if(n<0 && errno==EINTR)continue;
        if(n<0 || (p.revents&POLLNVAL))refused("Seed assinada: falha no canal local");
        if(n>0) { alive(until); return; }
    }
}
void write_all(int fd,const uint8_t* data,std::size_t bytes,Deadline until) {
    while(bytes) {
        alive(until);
        const ssize_t n=send(fd,data,bytes,MSG_NOSIGNAL|MSG_DONTWAIT);
        if(n<0 && errno==EINTR)continue;
        if(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) {wait_for(fd,POLLOUT,until);continue;}
        if(n<=0)refused("Seed assinada: envio do desafio falhou");
        data+=n; bytes-=static_cast<std::size_t>(n);
    }
}
ssize_t receive(int fd,void* data,std::size_t bytes,Deadline until) {
    for (;;) {
        alive(until);
        const ssize_t n=recv(fd,data,bytes,MSG_DONTWAIT);
        if(n<0 && errno==EINTR)continue;
        if(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) {wait_for(fd,POLLIN,until);continue;}
        if(n<0)refused("Seed assinada: leitura da resposta falhou");
        return n;
    }
}
void verify(const PublicKey& key,const Generation& vm,const Challenge& challenge,
            const rxsecure::Array<uint8_t,RESPONSE_BYTES>& reply,Seed& seed) {
    if (std::memcmp(reply.data(),RESPONSE_MAGIC,8) ||
        !std::equal(vm.begin(),vm.end(),reply.data()+8) ||
        !std::equal(challenge.begin(),challenge.end(),reply.data()+24))
        refused("Seed assinada: resposta nao corresponde ao desafio ou a geracao");
    if (std::all_of(reply.data()+56,reply.data()+88,[](uint8_t b){return b==0;}) ||
        std::all_of(reply.data()+56,reply.data()+88,[](uint8_t b){return b==0xff;}))
        refused("Seed assinada: valor reservado");
    crypto::require();
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> public_key(
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,nullptr,key.data(),key.size()),EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if(!public_key || !ctx ||
       EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,public_key.get())!=1 ||
       EVP_DigestVerify(ctx.get(),reply.data()+SIGNED_BYTES,RESPONSE_BYTES-SIGNED_BYTES,
                        reply.data(),SIGNED_BYTES)!=1)
        refused("Seed assinada: assinatura Ed25519 invalida");
    std::copy_n(reply.data()+56,seed.size(),seed.begin());
}

bool load_key(PublicKey& key) {
    int descriptor;
    do { descriptor=open(KEY_FILE,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK); }
    while(descriptor<0 && errno==EINTR);
    const Fd file(descriptor);
    if(file.value<0) {
        if(errno==ENOENT) return false;
        refused("Seed assinada: chave publica inacessivel");
    }
    struct stat st{};
    if(fstat(file.value,&st) || !S_ISREG(st.st_mode) || st.st_uid!=0 ||
       (st.st_mode & (S_IWGRP|S_IWOTH)) || st.st_size!=static_cast<off_t>(key.size()))
        refused("Seed assinada: chave publica invalida");
    std::size_t used=0;
    while(used<key.size()) {
        const auto n=read(file.value,key.data()+used,key.size()-used);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)refused("Seed assinada: chave publica incompleta");
        used+=static_cast<std::size_t>(n);
    }
    uint8_t extra=0;
    ssize_t tail;
    do{tail=read(file.value,&extra,1);}while(tail<0 && errno==EINTR);
    if(tail!=0 || all(key,0) || all(key,0xff))
        refused("Seed assinada: chave publica invalida");
    return true;
}

void connect_source(int fd,Deadline until) {
    sockaddr_un path{};
    path.sun_family=AF_UNIX;
    static_assert(sizeof(SOCKET_PATH)<=sizeof(path.sun_path),"Unix path too long");
    std::memcpy(path.sun_path,SOCKET_PATH,sizeof(SOCKET_PATH));
    if(connect(fd,reinterpret_cast<const sockaddr*>(&path),sizeof(path))) {
        if(errno!=EINPROGRESS && errno!=EINTR)
            refused("Seed assinada: fonte local indisponivel");
        wait_for(fd,POLLOUT,until);
        int error=0; socklen_t size=sizeof(error);
        if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size)||error)
            refused("Seed assinada: falha na conexao local");
    }
    struct ucred peer{};
    socklen_t size=sizeof(peer);
    if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size) || size!=sizeof(peer) || peer.uid!=0)
        refused("Seed assinada: fonte local nao pertence ao root");
}

void exchange_until(int fd,const PublicKey& key,const Generation& vm,
                    const Challenge& challenge,Seed& seed,Deadline until) {
    if(all(vm,0) || all(vm,0xff) || all(challenge,0))
        refused("Seed assinada: geracao ou desafio invalido");
    std::array<uint8_t,REQUEST_BYTES> req{};
    std::memcpy(req.data(),REQUEST_MAGIC,8);
    std::copy(vm.begin(),vm.end(),req.begin()+8);
    std::copy(challenge.begin(),challenge.end(),req.begin()+24);
    write_all(fd,req.data(),req.size(),until);
    rxsecure::Array<uint8_t,RESPONSE_BYTES> reply{};
    std::size_t used=0;
    while(used<reply.size()) {
        const ssize_t n=receive(fd,reply.data()+used,reply.size()-used,until);
        if(!n)refused("Seed assinada: resposta truncada");
        used+=static_cast<std::size_t>(n);
    }
    uint8_t extra=0;
    if(receive(fd,&extra,1,until)!=0)refused("Seed assinada: resposta maior que o limite");
    verify(key,vm,challenge,reply,seed);
}
}

void exchange(int fd,const PublicKey& key,const Generation& vm,const Challenge& challenge,
              Seed& seed,std::chrono::milliseconds timeout) {
    exchange_until(fd,key,vm,challenge,seed,Clock::now()+timeout);
}

static bool collect(const Generation& vm,const Challenge& challenge,Seed& seed) {
    PublicKey key{};
    if(!load_key(key))return false;
    const auto until=Clock::now()+std::chrono::seconds(3);
    const Fd fd(socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0));
    if(fd.value<0)refused("Seed assinada: socket indisponivel");
    connect_source(fd.value,until);
    exchange_until(fd.value,key,vm,challenge,seed,until);
    return true;
}
} }

bool rx_salt_signed_seed(const cifra::signed_seed::Generation& vm,
                         const cifra::signed_seed::Challenge& challenge,
                         cifra::signed_seed::Seed& seed) {
    return cifra::signed_seed::collect(vm,challenge,seed);
}
