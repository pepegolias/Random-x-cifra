#include "key_shares.hpp"
#include "padding_payload.hpp"
#include "wav_envelope.hpp"
#include "pq_transport.hpp"
#include "padded_archive.hpp"
#include "swap_guard.hpp"
#include "cet_runtime.hpp"
#include "trap_guard.hpp"
#include <thread>
#include "platform_qualification.hpp"
#include "snp_attestation.hpp"
#include "memory_encryption.hpp"
#include "power_guard.hpp"
#include "execution_integrity.hpp"
#include "cifra.hpp"
#include "argon2id_hash.hpp"
#include "cpu_hardening.hpp"
#include <fstream>
#include <atomic>
#include "iv_journal.hpp"
#include "remote_random.hpp"
#include "salt.hpp"
#include "memory_pool.hpp"
#include "dma_watch.hpp"
#include "pending_file.hpp"
#include "volatile_output.hpp"
#include "opaque_volume.hpp"
#include "cost_verifier.hpp"
#include "hardware_counter.hpp"
#include "time_guard.hpp"
#include "roughtime.hpp"
#include "crypto_runtime.hpp"
#include "instance_entropy.hpp"
#include <memory>
#include <functional>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <poll.h>
#include <unistd.h>

namespace {
static_assert(ATOMIC_BOOL_LOCK_FREE==2,"CLI cancellation needs a signal-safe atomic flag");
std::atomic<bool> stopped{false};
void interrupt(int) noexcept {stopped.store(true,std::memory_order_relaxed);}
struct FD {
    int value;
    explicit FD(int fd):value(fd){if(fd<0)throw std::runtime_error(std::strerror(errno));}
    ~FD(){if(value>=0)::close(value);}
    FD(const FD&)=delete;FD& operator=(const FD&)=delete;
};
struct Secrets {
    cifra::SecretKey key{1280};
    cifra::Target target{};
    ~Secrets(){key.clear();cifra::wipe(target.data(),target.size());}
};
struct SecretBytes {
    cifra::Bytes value;
    ~SecretBytes(){cifra::wipe(value.data(),value.size());}
};
void random_bytes(uint8_t* data,size_t size){
    rx_secure_random(data,size);
}
using Check = std::function<void()>;
void check_input(const Check& check){if(check)check();}
cifra::Bytes read_file(const std::string& path,size_t limit,const Check& check={}){
    check_input(check);
    FD fd(::open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NONBLOCK));struct stat st;
    if(::fstat(fd.value,&st)!=0)throw std::runtime_error("Falha ao ler metadados do arquivo");
    if(!S_ISREG(st.st_mode)||st.st_size<0||uint64_t(st.st_size)>limit)throw std::runtime_error("Entrada deve ser arquivo regular dentro do limite de tamanho");
    SecretBytes bytes;bytes.value.resize(size_t(st.st_size));size_t done=0;
    while(done<bytes.value.size()){
        check_input(check);
        ssize_t n=::read(fd.value,bytes.value.data()+done,std::min<size_t>(65536,bytes.value.size()-done));
        if(n<0&&errno==EINTR)continue;
        if(n<=0)throw std::runtime_error("Falha ao ler arquivo ou arquivo alterado durante a leitura");
        done+=size_t(n);check_input(check);
    }
    rxsecure::Array<uint8_t,1> extra;ssize_t n;
    do{check_input(check);n=::read(fd.value,extra.data(),1);}while(n<0&&errno==EINTR);
    check_input(check);
    if(n!=0)throw std::runtime_error("Arquivo alterado durante a leitura");
    cifra::Bytes result;result.swap(bytes.value);return result;
}
void ensure_new(const std::string& path){
    if(path.empty())throw std::invalid_argument("Caminho de saida vazio");
    struct stat st;
    if(::lstat(path.c_str(),&st)==0)throw std::runtime_error("A saida ja existe; use outro nome");
    if(errno!=ENOENT)throw std::runtime_error("Nao foi possivel verificar o caminho de saida");
}
using cifra::output::PendingFile;
using cifra::output::VolatileDestination;
using cifra::output::VolatilePendingFile;
void write_volatile(const VolatileDestination& out,const uint8_t* data,size_t size,const Check& check={}) {
    VolatilePendingFile file(out,data,size,check);file.publish();file.retain();
}
struct Args {
    std::map<std::string,std::string> values;
    std::vector<std::string> share_paths;
    bool portable=false;
    Args(int argc,char** argv){
        for(int i=2;i<argc;++i){std::string a=argv[i];
            if(a=="--key-share"){
                if(i+1==argc||share_paths.size()>=cifra::shares::max_shares)
                    throw std::invalid_argument("Informe caminhos para ate 32 cotas");
                share_paths.emplace_back(argv[++i]);continue;
            }
            if(a=="--portable"){if(portable)throw std::invalid_argument("Opcao duplicada");portable=true;continue;}
            if(a.size()<3||a.substr(0,2)!="--"||i+1==argc||values.count(a))throw std::invalid_argument("Opcao invalida, duplicada ou sem valor");
            values[a]=argv[++i];
        }
    }
    bool has(const char* k)const{return values.count(k)!=0;}
    const std::string& get(const char* k)const{auto i=values.find(k);if(i==values.end())throw std::invalid_argument(std::string("Falta ")+k);return i->second;}
    void allow(std::initializer_list<const char*> names,bool use_portable=true)const{
        std::set<std::string> accepted;for(auto s:names)accepted.insert(s);
        for(auto& p:values)if(!accepted.count(p.first))throw std::invalid_argument("Opcao desconhecida");
        if(!share_paths.empty()&&!accepted.count("--key-share"))
            throw std::invalid_argument("--key-share nao se aplica a este comando");
        if(portable&&!use_portable)throw std::invalid_argument("--portable nao se aplica a este comando");
    }
};
template<size_t N> void read_secret(const std::string& path,rxsecure::Array<uint8_t,N>& secret,const char* label,const Check& check={}){
    SecretBytes b;b.value=read_file(path,N,check);
    if(b.value.size()!=N)throw std::runtime_error(std::string(label)+" deve ter exatamente "+std::to_string(N)+" bytes");
    std::copy(b.value.begin(),b.value.end(),secret.begin());
}
void read_secret(const std::string& path,cifra::SecretKey& secret,const char* label,const Check& check={}){
    SecretBytes bytes;bytes.value=read_file(path,secret.size(),check);
    if(bytes.value.size()!=secret.size())throw std::runtime_error(std::string(label)+" deve ter exatamente 1280 bytes");
    secret.capture(bytes.value.data(),bytes.value.size());
}
void read_operation_key(const Args& args,cifra::SecretKey& key,const Check& check){
    using namespace cifra::shares;
    if(args.has("--key")==!args.share_paths.empty())
        throw std::invalid_argument("Informe --key ou cotas --key-share, nao os dois");
    if(args.has("--key")){read_secret(args.get("--key"),key,"A chave",check);return;}
    rxsecure::Array<uint8_t,key_size> reconstructed{};
    std::vector<cifra::Bytes> buffers;
    buffers.reserve(args.share_paths.size());
    Cohort cohort;
    for(const auto& path:args.share_paths){
        auto part=read_file(path,wire_size,check);
        cohort.accept(part.data(),part.size());
        buffers.push_back(std::move(part));
    }
    if(!cohort.complete())throw std::invalid_argument("Informe exatamente o limiar de cotas");
    const auto k=cohort.threshold;
    for(size_t i=0;i<k;++i){
        check_input(check);
        const auto f=weight(cohort.indices.data(),k,i);
        auto& part=buffers[i];
        for(size_t j=0;j<key_size;++j)reconstructed[j]^=multiply(f,part[meta_size+j]);
        cifra::wipe(part.data(),part.size());
        part.clear();
    }
    check_input(check);
    key.capture(reconstructed.data(),reconstructed.size());
}
uint32_t identifier(const std::string& text){
    if(text.empty())throw std::invalid_argument("Identificador vazio");
    uint64_t n=0;for(char c:text){if(c<'0'||c>'9')throw std::invalid_argument("IDs devem ser inteiros positivos");
        n=n*10+uint64_t(c-'0');if(n>UINT32_MAX)throw std::invalid_argument("ID excede 32 bits");}
    if(!n)throw std::invalid_argument("IDs devem ser maiores que zero");return uint32_t(n);
}
uint64_t epoch_number(const std::string& text,bool allow_zero=false){
    uint64_t n=0;if(text.empty())throw std::invalid_argument("Epoca vazia");
    for(char c:text){if(c<'0'||c>'9'||n>(UINT64_MAX-uint64_t(c-'0'))/10)throw std::invalid_argument("Epoca invalida");n=n*10+uint64_t(c-'0');}
    if(!n&&!allow_zero)throw std::invalid_argument("Epoca zero nao permitida");return n;
}
class PepperPipe {
    int fd_;
    const Check& check_;
    const std::chrono::steady_clock::time_point deadline_;
public:
    PepperPipe(const std::string& value,const Check& check,int seconds)
        : fd_(-1),check_(check),deadline_(std::chrono::steady_clock::now()+std::chrono::seconds(seconds)) {
        check_input(check_);
        const auto raw=epoch_number(value,true);
        if(raw>INT32_MAX)throw std::invalid_argument("Descritor invalido");
        fd_=int(raw);struct stat st{};
        if(fstat(fd_,&st)||(!S_ISFIFO(st.st_mode)&&!S_ISSOCK(st.st_mode)))
            throw std::runtime_error("Pepper deve chegar por pipe/socket, nao arquivo/argv/ambiente");
    }
    size_t read(uint8_t* destination,size_t size){
        for(;;){
            check_input(check_);
            const auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline_-std::chrono::steady_clock::now()).count();
            if(stopped||remaining<=0)throw std::runtime_error("Pepper indisponivel");
            pollfd wait{fd_,POLLIN,0};
            const int ready=::poll(&wait,1,int(std::min<int64_t>(remaining,100)));
            const int poll_error=errno;
            check_input(check_);
            if(ready==0||(ready<0&&poll_error==EINTR))continue;
            if(ready<0||(wait.revents&(POLLERR|POLLNVAL)))throw std::runtime_error("Pepper indisponivel");
            const ssize_t n=::read(fd_,destination,size);
            const int read_error=errno;
            check_input(check_);
            if(n<0&&(read_error==EINTR||read_error==EAGAIN||read_error==EWOULDBLOCK))continue;
            if(n<0)throw std::runtime_error("Pepper indisponivel");
            return size_t(n);
        }
    }
};

rxsecure::Array<uint8_t,32> read_pepper_pipe(const std::string& value,const Check& check={}){
    PepperPipe input(value,check,30);
    rxsecure::Array<uint8_t,32> pepper;size_t done=0;
    while(done<pepper.size()){
        const size_t n=input.read(pepper.data()+done,pepper.size()-done);
        if(!n)throw std::runtime_error("Pepper deve conter 32 bytes");
        done+=n;
    }
    rxsecure::Array<uint8_t,1> extra;
    if(input.read(extra.data(),extra.size())!=0)
        throw std::runtime_error("Pepper deve conter exatamente 32 bytes e EOF");
    return pepper;
}

// Pinentry sends one 64-hex data line for GETPIN. Read it inside the protected
// backend, not in Tk, and never include a received line in an error or a log.
rxsecure::Array<uint8_t,32> read_pepper_pinentry(const std::string& value,const Check& check={}){
    PepperPipe input(value,check,120);
    rxsecure::Array<uint8_t,32> pepper;
    rxsecure::Array<uint8_t,512> line;
    size_t size=0,total=0;
    bool received=false,accepted=false;
    const auto invalid=[](){return std::runtime_error("Pepper cancelado ou invalido; informe 64 digitos hexadecimais");};
    const auto digit=[](uint8_t c)->int {
        if(c>='0'&&c<='9')return c-'0';
        if(c>='a'&&c<='f')return c-'a'+10;
        if(c>='A'&&c<='F')return c-'A'+10;
        return -1;
    };
    while(size<line.size()&&total<4096){
        if(!input.read(line.data()+size,1)){
            if(size==0&&received&&accepted)return pepper;
            break;
        }
        ++total;
        if(line[size]!='\n'){++size;continue;}
        if(size>=2&&line[0]=='D'&&line[1]==' '){
            if(received||size!=2+2*pepper.size())throw invalid();
            for(size_t i=0;i<pepper.size();++i){
                const int hi=digit(line[2+2*i]),lo=digit(line[3+2*i]);
                if(hi<0||lo<0)throw invalid();
                pepper[i]=uint8_t(16*hi+lo);
            }
            received=true;
        }else if(size>=2&&line[0]=='O'&&line[1]=='K'&&(size==2||line[2]==' ')){
            if(received)accepted=true;
        }else if(!(size>=2&&line[0]=='S'&&line[1]==' ')){
            throw invalid();
        }
        rx_secure_wipe(line.data(),line.size());
        size=0;
    }
    throw invalid();
}
constexpr char CLI_VERSION[]="v0.19";
void help(){std::cout<<"RandomX-Cifra | cifra "<<CLI_VERSION<<R"( | Linux x86-64
Novos arquivos: RXCIFR19 (CTR-FF8192 + ChaCha20 + HMAC-SHA-512/256).
Leitura: RXCIFR15 (AES-256-GCM), RXCIFR16, RXCIFR17 e RXCIFR18 (legados).

  authority-gen --secret-out autoridade.key --public-out autoridade.pub
  policy-sign --authority-key autoridade.key --epoch N --out politica.bin [--lanes N]
  security-init --authority-public autoridade.pub --policy politica.bin --pepper-fd FD
  policy-advance --policy nova-politica.bin
  --roughtime-check  Verifica o intervalo UTC assinado; nao carrega chaves.

  keygen --in minha-chave.txt --out chave.bin
  saltgen --out salt.bin
  salt-enroll-counter [--previous /caminho/estado-anterior]
  ivgen --out iv-central-dia.bin
  iv-derive --central-iv iv-central-dia.bin --day YYYY-MM-DD
            --group ID --user ID --out usuario.iv
  iv-journal-migrate --in legado.ivlog --out novo.ivlog
  key-split --key chave --threshold K --shares N --out-prefix /ramfs/lote
  seal e unlock aceitam --key-share repetido em vez de --key.
  seal --in original --out segredo.rxc --key chave.bin --target-out segredo.target
       --iv-user usuario.iv --iv-state contadores.ivlog
       [--salt salt.bin] [--block bloco.bin] [--cover-wav original.wav] [--kdf-profile gpu-stream29]
  unlock --in segredo.rxc --out recuperado --key chave.bin --target segredo.target
         [--portable]
  info --in arquivo.rxc
  opaque-pack --first A.rxc --first-key chaveA --second B.rxc --second-key chaveB
              --slot-capacity BYTES --out volume
  opaque-unpack --in volume --key chave --out arquivo-em-ramfs.rxc
  pad-pack --in arquivo.rxc --key chave-aleatoria-de-32-bytes --out pacote.rxp [--bucket-mib N]
  pad-unpack --in pacote.rxp --key chave-aleatoria-de-32-bytes --out arquivo.rxc
  cost-init --key credencial --out registro [--passes N]
  cost-upgrade --in registro --out novo-registro --passes N
  cost-check --in registro --key credencial [--target-ms N --upgrade-out novo-registro]

Tres niveis: IV central diario -> IV de grupo -> IV de usuario.
ivgen obtem o IV central diario de 1024 bytes via HTTPS de csprng.xyz.
seal exige a ficha derivada e reserva um contador persistente por arquivo.
O contador nao e um quarto nivel. Preserve o mesmo estado para cada ficha.
IV e bloco completo possuem 1024 bytes. O contador inteiro e big-endian.
Gerador: XOR -> mistura BlaMka RFC -> Feistel 320 rodadas -> XOR com R.
As metades Feistel possuem 512 bytes. A cauda do arquivo usa os bytes necessarios.
Nos formatos 16/17, HMAC autentica o cabecalho e a camada cifrada.
Arvore baseada na topologia
RFC 2627, nao seu protocolo completo de KEKs.
Um unico fluxo: chave + salt -> BLAKE2b/H' -> XOR -> estado -> RandomX ->
compara target secreto -> Argon2id/KDK -> derivacao larga -> autentica -> CTR.
RXCIFR19 usa derivacao propria BLAKE2b-512: DEK (1280 bytes), MAC e ChaCha20 (32 bytes cada).
seal busca os dois nonces publicos em csprng.xyz; unlock le os nonces do arquivo.
KDK e destruida antes da cifra de dados; DEK nunca e entrada do Argon2id.
Chave ativa, KDK, DEK, chave MAC e mascaras usam dois fragmentos XOR na RAM.
A chave tem 1280 bytes. O target de 1280 bytes e gerado durante seal, salvo
separadamente com permissao 0600 e nunca exibido. Guarde ambos em segredo.
O salt tem 1280 bytes, e concatenado com a chave em campos de
tamanho explicito antes do BLAKE2b. No cabecalho e protegido por
AES-256-KW (1288 bytes), com chave derivada do pepper. --salt aceita um arquivo
ja gerado por saltgen; sem essa opcao, seal pede 1280 bytes novos a csprng.xyz.
Ao selar, essa entrada e misturada com CSPRNG local e contexto por BLAKE2b.
keygen exige arquivo escolhido pelo usuario (1..1280 bytes, inclusive quebras de
linha) e concatena exatamente os bytes que faltam recebidos da API, sem padding.
Com 1280 bytes de entrada, nao ha consulta. Guarde a chave.bin completa: repetir
a geracao com o mesmo texto curto produz outra chave. O texto nao e enviado.
API: https://csprng.xyz/v1/api?length=N&format=base64 (length, nao legth).
HTTPS e JSON/Base64 sao verificados; erros interrompem, sem fallback local.
O provedor conhece o complemento que fornece; ele nao substitui o segredo escolhido.
Geracao requer rede; unlock, arvore e cifra sao locais. Data e IDs sao manuais.
Saidas em claro (chaves, sais, IVs, target e dados recuperados) exigem ramfs.
Ciphertext, politica assinada, chave publica e diario de IV mantem seus caminhos.
Mascaras de RAM, desafio e limpeza continuam usando o CSPRNG local do kernel.
Pepper obrigatorio de 32 bytes e autoridade/epoca minima ficam no keyring do
kernel por UID, nunca em variavel de ambiente ou no .rxc. security-init recebe
32 bytes CSPRNG de um cofre separado, por pipe/socket, seguido de EOF.
Nao e um HSM e nao oferece persistencia apos reboot: reprovisione o MESMO
pepper e a epoca atual a partir do cofre. Sem esse valor nao ha recuperacao.
policy-advance aceita somente epocas maiores assinadas pela autoridade atual;
arquivos com epoca abaixo do novo piso deixam de abrir. Migre-os antes.
PoW de 16 bits, politica Ed25519 e MAC de cabecalho precedem a KDF pesada.
O cabecalho completo entra no campo X nativo de Argon2id; pepper entra em K.
O .rxc nao contem target, chave ou estados derivados. O target e derivado;
quem conhece a chave e tem acesso ao pepper pode recalcula-lo.
Argon2id: 1 GiB / t=4 / p autenticado pela topologia fisica. Reserve 2 GiB de RAM e de limite MEMLOCK por processo.
Obrigatorio: paginas bloqueadas, exclusao de dumps, limpeza CSPRNG -> zeros.
Nao ha opcao para desligar essas protecoes. Falhas impedem a operacao.
--security-check testa as protecoes e a alocacao simultanea de Argon2id/cache.
--portable seleciona interpretador e AES por software, com o mesmo protocolo.
Arquivos: ate 64 MiB. Saidas novas, sem sobrescrita. Nao ha busca publica.
O IV efetivo e o contexto publico ficam no .rxc; a raiz diaria nao e gravada nele.
Pool: um bucket de 1 GiB, orcamento de 2 GiB, teto de 70%, fila de ate 60s.
Uma operacao pesada por UID. Requer cgroup v2 visivel. Nao garante ausencia de OOM.
pq-keygen --seed-out <ramfs> --public-out <arquivo>
pq-key-wrap --in <chave 1280 bytes> --recovery <32 bytes aleatorios> --public <chave publica> --out <pacote>
pq-key-unwrap --in <pacote> --recovery <32 bytes aleatorios> --seed <seed privada> --out <ramfs>

RXCIFR01/02/03/04/05/06/07/08/09/10 requerem a versao correspondente para recuperacao.
Diarios RXIVLG11: pare todos os gravadores e use iv-journal-migrate --in LEGADO --out NOVO.
Em seguida use so o NOVO em --iv-state e nunca reinicie o diario com a mesma ficha.
Exit codes: 0=sucesso, 1=erro, 2=autenticacao invalida, 74=falha fatal de protecao/limpeza, 130=interrompido.
)";}
}
static int run_main(int argc,char** argv){
    rxargon::InterruptionScope cancel_argon2(stopped);
    rxargon::IdleScope idle_argon2(cifra::swapguard::protect_cli_idle);
    try{
        if(argc<2||std::string(argv[1])=="--help"||std::string(argv[1])=="help"){help();return 0;}
        std::string command=argv[1];
        if(command=="--version"){std::cout<<"RandomX-Cifra sem R3 (base reconciliada) / cifra "<<CLI_VERSION<<" / RXCIFR19 (le RXCIFR15/16/17/18) / pepper e memoria protegida obrigatorios\n"<<(rx_argon2id_masked_enabled()?"Argon2id: mascaramento nativo experimental":"Argon2id: sem mascaramento nativo")<<'\n';return 0;}
        if(command=="--roughtime-check"){
            if(argc!=2)throw std::invalid_argument("--roughtime-check nao recebe argumentos");
            cifra::crypto::require();
            const auto now=cifra::roughtime::current();
            std::cout<<"RXC-ROUGHTIME-1 "<<now.lower<<' '<<now.upper<<'\n';
            return 0;
        }
        if(command=="--cet-check"){
            cifra::cet::require_locked_shadow_stack();
            bool inherited=false;
            std::thread child([&]{inherited=cifra::cet::shadow_stack_active();});
            child.join();
            if(!inherited)throw std::runtime_error("CET shadow stack nao herdada pelo thread");
            std::cout<<"Shadow Stack ativa desde o startup, travada e herdada pelo thread\n";
            return 0;
        }
        if(command=="--attestation-check"){
            cifra::snp::require_debug_clear();
            cifra::snp::require_guest();
            std::cout<<"Laudo SEV-SNP e politica assinada verificados; nenhum segredo carregado\n";
            return 0;
        }
        if(command=="--platform-check"){
            const auto status=cifra::platform::inspect();
            std::cout<<cifra::platform::description(status)<<'\n';
            return status==cifra::platform::Status::Admitted?0:1;
        }
        if(command=="--security-check"){
            std::ifstream smt("/sys/devices/system/cpu/smt/active");
            int enabled=-1;
            if(smt>>enabled&&enabled==1)
                std::cerr<<"SMT ativo no host; so nucleos com irmas offline sao elegiveis.\n";
            rxargon::topology_lanes();
            rxargon::require_indirect_branch_mitigation();
            rxargon::Operation admission;
            struct Region {
                void* p;
                explicit Region(size_t n):p(rxsecure::allocate(n)){}
                ~Region(){rx_secure_free(p);}
            } cache(256*1024*1024);
            std::cout<<"Protecoes obrigatorias ativas; Argon2id e cache puderam ser bloqueados simultaneamente.\n";
            return 0;
        }
        Args args(argc,argv);
        if(command=="pq-keygen"){
            args.allow({"--seed-out","--public-out"},false);
            const auto& secret=args.get("--seed-out");const auto& pub=args.get("--public-out");
            if(secret==pub)throw std::invalid_argument("Use saidas separadas");
            VolatileDestination destination(secret);ensure_new(pub);
            rxplatform::DmaWatch watch;
            auto check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");watch.check();};
            check();SecretBytes seed;seed.value.resize(cifra::pq::SEED);
            random_bytes(seed.value.data(),seed.value.size());
            auto key=cifra::pq::public_key(seed.value);
            VolatilePendingFile s(destination,seed.value.data(),seed.value.size(),check);
            PendingFile p(pub,key.data(),key.size(),check);
            s.publish();p.publish();check();s.retain();p.retain();return 0;
        }
        if(command=="pq-key-wrap"||command=="pq-key-unwrap"){
            const bool wrap=command=="pq-key-wrap";
            if(wrap)args.allow({"--in","--recovery","--public","--out"},false);
            else args.allow({"--in","--recovery","--seed","--out"},false);
            const auto& out=args.get("--out");
            std::unique_ptr<VolatileDestination> output;
            if(wrap)ensure_new(out);else output.reset(new VolatileDestination(out));
            rxplatform::DmaWatch watch;
            auto check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");watch.check();};
            SecretBytes recovery,in,seed,key;
            recovery.value=read_file(args.get("--recovery"),cifra::pq::RECOVERY,check);
            in.value=read_file(args.get("--in"),wrap?cifra::pq::MASTER:cifra::pq::WIRE,check);
            if(wrap){
                const auto public_key=read_file(args.get("--public"),cifra::pq::PUBLIC,check);
                const auto blob=cifra::pq::wrap(in.value,recovery.value,public_key);
                PendingFile file(out,blob.data(),blob.size(),check);file.publish();check();file.retain();
            }else{
                seed.value=read_file(args.get("--seed"),cifra::pq::SEED,check);
                if(!cifra::pq::unwrap(in.value,recovery.value,seed.value,key.value)){
                    std::cerr<<"Falha de autenticacao\n";return 2;
                }
                write_volatile(*output,key.value.data(),key.value.size(),check);
            }
            return 0;
        }
        if(command=="authority-gen"){
            args.allow({"--secret-out","--public-out"},false);
            const auto& secret=args.get("--secret-out");const auto& pub=args.get("--public-out");
            if(secret==pub)throw std::invalid_argument("Use saidas separadas");
            VolatileDestination secret_destination(secret);ensure_new(pub);
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            auto keys=cifra::authority_generate();
            output_check();
            VolatilePendingFile s(secret_destination,keys.secret.data(),keys.secret.size(),output_check);
            PendingFile p(pub,keys.pub.data(),keys.pub.size(),output_check);
            s.publish();p.publish();s.retain();p.retain();
            std::cout<<"Autoridade criada. Mantenha a chave de assinatura fora do host de dados.\n";return 0;
        }
        if(command=="policy-sign"){
            args.allow({"--authority-key","--epoch","--out","--lanes"},false);ensure_new(args.get("--out"));
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            rxsecure::Array<uint8_t,32> seed;read_secret(args.get("--authority-key"),seed,"A chave Ed25519",output_check);
            uint64_t lanes=args.has("--lanes")?epoch_number(args.get("--lanes")):0;
            if(lanes>64)throw std::invalid_argument("Perfil suporta 1 a 64 nucleos fisicos");
            auto p=cifra::sign_policy(epoch_number(args.get("--epoch")),seed,uint32_t(lanes));output_check();auto bytes=p.serialize();
            PendingFile policy_file(args.get("--out"),bytes.data(),bytes.size(),output_check);
            policy_file.publish();policy_file.retain();std::cout<<"Politica assinada criada.\n";return 0;
        }
        if(command=="security-init"){
            args.allow({"--authority-public","--policy","--pepper-fd","--pepper-pinentry-fd"},false);
            const bool direct=args.has("--pepper-pinentry-fd");
            if(direct==args.has("--pepper-fd"))
                throw std::invalid_argument("Informe uma unica origem do pepper por descritor");
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            rxsecure::Array<uint8_t,32> pub;read_secret(args.get("--authority-public"),pub,"A chave publica",output_check);
            auto policy=cifra::Policy::parse(read_file(args.get("--policy"),cifra::POLICY_SIZE,output_check));
            auto pepper=direct?read_pepper_pinentry(args.get("--pepper-pinentry-fd"),output_check)
                              :read_pepper_pipe(args.get("--pepper-fd"),output_check);
            output_check();cifra::provision(pub,policy,pepper);
            std::cout<<"Pepper e politica provisionados no kernel. Preserve o pepper no cofre separado para reprovisionar apos reboot.\n";return 0;
        }
        if(command=="policy-advance"){
            args.allow({"--policy"},false);
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            auto policy=cifra::Policy::parse(read_file(args.get("--policy"),cifra::POLICY_SIZE,output_check));
            output_check();cifra::advance_policy(policy);std::cout<<"Piso de epoca avancado para "<<policy.epoch<<". Arquivos abaixo deste piso nao serao abertos.\n";return 0;
        }
        if(command=="key-split"){
            using namespace cifra::shares;
            args.allow({"--key","--threshold","--shares","--out-prefix"},false);
            const unsigned k=identifier(args.get("--threshold")),n=identifier(args.get("--shares"));
            if(k<2||k>n||n>max_shares)throw std::invalid_argument("Use 2 <= limiar <= total <= 32");
            const auto& prefix=args.get("--out-prefix");
            if(prefix.empty())throw std::invalid_argument("Prefixo de saida vazio");
            rxplatform::DmaWatch watch;
            auto check=[&](){if(stopped.load())throw std::runtime_error("Operacao interrompida");watch.check();};
            rxsecure::Array<uint8_t,key_size> original;
            read_secret(args.get("--key"),original,"A chave",check);
            SecretBytes coeff;coeff.value.resize((k-1)*key_size);
            random_bytes(coeff.value.data(),coeff.value.size());
            rxsecure::Array<uint8_t,wire_size> part{};
            std::copy_n(reinterpret_cast<const uint8_t*>("RXSHARE1"),8,part.data());
            part[8]=uint8_t(k);part[9]=uint8_t(n);
            random_bytes(part.data()+12,16);
            std::vector<std::unique_ptr<VolatileDestination>> destinations;
            std::vector<std::unique_ptr<VolatilePendingFile>> staged;
            for(unsigned i=1;i<=n;++i){
                check();
                part[10]=uint8_t(i);
                for(size_t j=0;j<key_size;++j)part[meta_size+j]=eval(original[j],coeff.value.data(),k,j,part[10]);
                destinations.emplace_back(new VolatileDestination(prefix+"."+std::to_string(i)+".rxshare"));
                staged.emplace_back(new VolatilePendingFile(*destinations.back(),part.data(),part.size(),check));
            }
            for(auto& file:staged)file->publish();
            check();
            for(auto& file:staged)file->retain();
            std::cout<<"Cotas geradas. Guarde em locais separados; a chave original nao foi alterada.\n";
            return 0;
        }
        if(command=="keygen"){
            args.allow({"--in","--out"},false);VolatileDestination volatile_destination(args.get("--out"));
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            SecretBytes chosen;chosen.value=read_file(args.get("--in"),1280,output_check);
            if(chosen.value.empty())throw std::invalid_argument("A chave escolhida deve ter de 1 a 1280 bytes");
            cifra::Key key;std::copy(chosen.value.begin(),chosen.value.end(),key.begin());
            cifra::remote::fill(key.data()+chosen.value.size(),key.size()-chosen.value.size(),nullptr,output_check);
            if(stopped)return 130;
            output_check();write_volatile(volatile_destination,key.data(),key.size(),output_check);std::cout<<"Chave de 1280 bytes criada: entrada preservada + complemento aleatorio da API. Guarde este .bin completo.\n";return 0;
        }
        if(command=="ivgen"){
            args.allow({"--out"},false);VolatileDestination volatile_destination(args.get("--out"));
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            cifra::IV iv{};cifra::remote::fill(iv.data(),iv.size(),nullptr,output_check);
            if(stopped)return 130;
            output_check();write_volatile(volatile_destination,iv.data(),iv.size(),output_check);std::cout<<"IV central de 1024 bytes criado; selecione-o ao derivar os IVs do dia.\n";return 0;
        }
        if(command=="salt-enroll-counter"){
            args.allow({"--previous"},false);
            cifra::Access access;
            cifra::tpm::enroll_protected_counter(access.pepper(),args.has("--previous")?args.get("--previous").c_str():nullptr);
            std::cout<<"Estado do contador cadastrado.\n";return 0;
        }
        if(command=="saltgen"){
            args.allow({"--out"},false);VolatileDestination volatile_destination(args.get("--out"));
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            cifra::Salt salt{};cifra::remote::fill(salt.data(),salt.size(),nullptr,output_check);
            if(stopped)return 130;
            output_check();cifra::Access access;
            salt=cifra::hybrid_salt(salt,0,0,0,0,true,output_check,&access.pepper());
            output_check();write_volatile(volatile_destination,salt.data(),salt.size(),output_check);std::cout<<"Seed de salt de 1280 bytes: API + CSPRNG local + BLAKE2b; use um salt novo por arquivo.\n";return 0;
        }
        if(command=="iv-derive"){
            args.allow({"--central-iv","--day","--group","--user","--out"},false);
            VolatileDestination volatile_destination(args.get("--out"));
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            cifra::IV central{};read_secret(args.get("--central-iv"),central,"O IV central",output_check);
            uint32_t day=cifra::parse_day(args.get("--day"));
            uint32_t group=identifier(args.get("--group")),user=identifier(args.get("--user"));
            std::cerr<<"Derivando a arvore diaria: central -> grupo -> usuario...\n";
            auto assignment=cifra::derive_user_iv(central,day,group,user);
            if(stopped)return 130;
            auto data=assignment.serialize();output_check();write_volatile(volatile_destination,data.data(),data.size(),output_check);
            std::cout<<"Ficha individual de IV criada.\n";return 0;
        }
        if(command=="iv-journal-migrate"){
            args.allow({"--in","--out"},false);
            rxplatform::DmaWatch output_watch;
            auto check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");output_watch.check();};
            cifra::migrate_iv_journal(args.get("--in"),args.get("--out"),check);
            std::cout<<"Diario migrado; preserve o legado fora de uso.\n";return 0;
        }
        if(command=="cost-init"||command=="cost-upgrade"||command=="cost-check"){
            const bool init=command=="cost-init",upgrade=command=="cost-upgrade";
            if(init)args.allow({"--key","--out","--passes"},false);
            else if(upgrade)args.allow({"--in","--out","--passes"},false);
            else args.allow({"--in","--key","--target-ms","--upgrade-out"},false);
            if(!init&&!upgrade&&args.has("--upgrade-out")&&!args.has("--target-ms"))
                throw std::invalid_argument("Informe --target-ms para atualizar durante a verificacao");
            rxplatform::DmaWatch watch;
            auto check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");watch.check();};
            const auto persist=[&](const std::string& path,const cifra::Bytes& bytes){
                const auto slash=path.find_last_of('/');
                const auto dir=slash==std::string::npos?std::string("."):slash==0?std::string("/"):path.substr(0,slash);
                FD directory(::open(dir.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC));
                PendingFile file(path,bytes.data(),bytes.size(),check);
                file.publish();
                if(::fsync(directory.value))throw std::runtime_error("Falha na sincronizacao do registro");
                file.retain();
            };
            check();cifra::Access access;const auto epoch=access.policy().epoch;
            if(init||upgrade){
                const auto& out=args.get("--out");ensure_new(out);
                const uint32_t passes=args.has("--passes")||upgrade?identifier(args.get("--passes")):4;
                if(init){
                    SecretBytes credential;credential.value=read_file(args.get("--key"),1280,check);
                    persist(out,cifra::costs::create(credential.value,epoch,passes,access.pepper(),check));
                }else{
                    auto record=read_file(args.get("--in"),cifra::costs::MAX_RECORD,check);
                    persist(out,cifra::costs::upgrade(record,epoch,passes,access.pepper(),check));
                }
                std::cout<<"Registro de verificacao criado.\n";return 0;
            }
            if(args.has("--upgrade-out"))ensure_new(args.get("--upgrade-out"));
            const auto record=read_file(args.get("--in"),cifra::costs::MAX_RECORD,check);
            const auto profile=cifra::costs::inspect(record,access.pepper());
            SecretBytes credential;credential.value=read_file(args.get("--key"),1280,check);
            cifra::timeguard::admit("credential-check",check,&access.pepper());
            const auto start=std::chrono::steady_clock::now();
            const bool migrate=args.has("--upgrade-out");
            if(!cifra::costs::verify(record,credential.value,migrate?profile.epoch:epoch,access.pepper(),check)){
                std::cerr<<"Falha de verificacao\n";return stopped?130:2;
            }
            if(args.has("--target-ms")){
                const auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now()-start).count();
                const uint32_t passes=cifra::costs::recommend(profile.passes,uint64_t(std::max<int64_t>(1,elapsed)),
                                                               epoch_number(args.get("--target-ms")));
                if(migrate){
                    if(epoch<=profile.epoch||passes<=profile.passes)
                        throw std::runtime_error("Sem aumento validado de custo e epoca; registro anterior preservado");
                    persist(args.get("--upgrade-out"),cifra::costs::upgrade(record,epoch,passes,access.pepper(),check));
                }else std::cout<<"Passes sugeridos: "<<passes<<"\n";
            }
            std::cout<<"Credencial verificada.\n";return 0;
        }
        if(command=="pad-pack"||command=="pad-unpack"){
            const bool pack=command=="pad-pack";
            if(pack)args.allow({"--in","--key","--out","--bucket-mib"},false);
            else args.allow({"--in","--key","--out"},false);
            const auto& output=args.get("--out");ensure_new(output);
            rxplatform::DmaWatch watch;
            auto check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");watch.check();};
            SecretBytes key;
            key.value=read_file(args.get("--key"),32,check);
            const auto input=read_file(args.get("--in"),cifra::padding::MaxWire,check);
            cifra::Bytes result;
            if(pack){
                size_t bucket=0;
                if(args.has("--bucket-mib")){
                    const auto requested=epoch_number(args.get("--bucket-mib"));
                    if(requested>64)throw std::invalid_argument("Bucket fora da faixa 1–64 MiB");
                    bucket=size_t(requested);
                }
                result=cifra::padding::pack(input,key.value,bucket);
            }else if(!cifra::padding::unpack(input,key.value,result)){
                std::cerr<<"Falha de autenticacao\n";return 2;
            }
            PendingFile f(output,result.data(),result.size(),check);
            f.publish();check();f.retain();return 0;
        }
        if(command=="opaque-pack"||command=="opaque-unpack"){
            const bool pack=command=="opaque-pack";
            if(pack)args.allow({"--first","--first-key","--second","--second-key","--slot-capacity","--out"},false);
            else args.allow({"--in","--key","--out"},false);
            const auto& out=args.get("--out");
            std::unique_ptr<VolatileDestination> destination;
            if(pack)ensure_new(out);else destination.reset(new VolatileDestination(out));
            rxplatform::DmaWatch watch;
            auto check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");watch.check();};
            auto archive=[](const cifra::Bytes& v){
                return v.size()>=cifra::HEADER_SIZE&&std::memcmp(v.data(),"RXCIFR1",7)==0&&(v[7]>='5'&&v[7]<='9');
            };
            check();cifra::Access access;
            if(pack){
                const auto capacity=epoch_number(args.get("--slot-capacity"));
                if(capacity>cifra::opaque::MAX_CAPACITY)throw std::invalid_argument("Capacidade de slot excedida");
                const auto a=read_file(args.get("--first"),size_t(capacity),check);
                const auto b=read_file(args.get("--second"),size_t(capacity),check);
                if(!archive(a)||!archive(b))throw std::invalid_argument("Informe dois arquivos RXCIFR15/16/17/18/19 ja cifrados");
                SecretBytes ca,cb;
                ca.value=read_file(args.get("--first-key"),1280,check);
                cb.value=read_file(args.get("--second-key"),1280,check);
                const auto volume=cifra::opaque::pack(a,ca.value,b,cb.value,size_t(capacity),access.pepper(),check);
                PendingFile file(out,volume.data(),volume.size(),check);
                file.publish();file.retain();
                std::cout<<"Volume cifrado criado.\n";return 0;
            }
            const auto volume=read_file(args.get("--in"),cifra::MAX_PLAIN,check);
            SecretBytes key,item;
            key.value=read_file(args.get("--key"),1280,check);
            if(!cifra::opaque::unpack(volume,key.value,access.pepper(),item.value,check)||!archive(item.value)){
                std::cerr<<"Falha de autenticacao\n";return stopped?130:2;
            }
            write_volatile(*destination,item.value.data(),item.value.size(),check);
            std::cout<<"Arquivo cifrado recuperado em ramfs.\n";return 0;
        }
        if(command=="seal"){
            args.allow({"--in","--out","--key","--key-share","--target-out","--iv-user","--iv-state","--salt","--block","--cover-wav","--kdf-profile"});
            const bool profile29=args.has("--kdf-profile");
            if(profile29&&args.get("--kdf-profile")!="gpu-stream29")throw std::invalid_argument("Perfil KDF desconhecido");
            const auto& output=args.get("--out");const auto& target_path=args.get("--target-out");
            if(output==target_path)throw std::invalid_argument("Ciphertext e target precisam de arquivos separados");
            const auto& state_path=args.get("--iv-state");
            for(const auto* name:{"--in","--out","--target-out","--iv-user"})
                if(state_path==args.get(name))throw std::invalid_argument("O estado dos IVs precisa de um caminho separado");
            if(args.has("--key")&&state_path==args.get("--key"))
                throw std::invalid_argument("O diario nao pode ser a chave");
            for(const auto& part:args.share_paths)if(state_path==part)
                throw std::invalid_argument("O diario nao pode ser uma cota");
            for(const auto* name:{"--salt","--block","--cover-wav"})
                if(args.has(name)&&state_path==args.get(name))throw std::invalid_argument("O estado dos IVs precisa de um caminho separado");
            ensure_new(output);VolatileDestination target_destination(target_path);
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            cifra::Access access;
            auto assignment=cifra::IvAssignment::parse(read_file(args.get("--iv-user"),cifra::IV_ASSIGNMENT_SIZE,output_check));
            cifra::Envelope e;e.gpu_stream29=profile29;Secrets s;read_operation_key(args,s.key,output_check);
            if(args.has("--salt"))read_secret(args.get("--salt"),e.salt,"O salt",output_check);
            else cifra::remote::fill(e.salt.data(),e.salt.size(),nullptr,output_check);
            if(args.has("--block")){SecretBytes b;b.value=read_file(args.get("--block"),cifra::MAX_PLAIN,output_check);cifra::Bytes transcript{'R','X','C','/','C','H','A','L','L','E','N','G','E','/','v','1','6'};
                transcript.insert(transcript.end(),b.value.begin(),b.value.end());
                auto expanded=cifra::blake_long(transcript.data(),transcript.size(),e.challenge.size());
                std::copy(expanded.begin(),expanded.end(),e.challenge.begin());}
            else random_bytes(e.challenge.data(),e.challenge.size());
            SecretBytes plain;plain.value=read_file(args.get("--in"),cifra::MAX_PLAIN,output_check);
            const size_t padded_size=cifra::padding::size_for(plain.value.size(),cifra::MAX_PLAIN);
            cifra::Bytes cover;
            if(args.has("--cover-wav")){
                cover=read_file(args.get("--cover-wav"),cifra::wav::max_cover,output_check);
                cifra::wav::require_capacity(cover,padded_size+cifra::WIDE_HEADER_SIZE+32,output_check);
            }
            {
                rxsecure::Array<uint8_t,cifra::padding::block_size> padding_source;
                cifra::remote::fill(padding_source.data(),padding_source.size(),nullptr,output_check);
                output_check();
                cifra::padding::append(plain.value,padding_source.data(),padding_source.size(),cifra::MAX_PLAIN);
                e.padded=true;
            }
            if(stopped)return 130;
            output_check();
            const auto nonces=cifra::remote::wide_nonces(nullptr,output_check);
            std::array<uint8_t,RX_SALT_VM_ID_BYTES> before{},after{};
            const int generation=rx_salt_generation_id(before.data());
            if(generation!=0&&generation!=1)throw std::runtime_error("Geracao da VM nao verificada");
            uint32_t sequence=cifra::reserve_sequence(state_path,assignment,output_check);
            std::cerr<<"IV reservado. Cifrando arquivo...\n";
            e=cifra::seal(e,s.key,plain.value,s.target,assignment,sequence,access,nonces,true,output_check);
            if(stopped)return 130;
            output_check();
            auto encoded=e.serialize();
            if(!cover.empty())
                encoded=cifra::wav::pack(std::move(cover),encoded,s.key,s.target,access.pepper(),output_check);
            VolatilePendingFile target_file(target_destination,s.target.data(),s.target.size(),output_check);
            PendingFile cipher_file(output,encoded.data(),encoded.size(),output_check);
            if(stopped)return 130;
            if(rx_salt_generation_id(after.data())!=generation || before!=after)
                throw std::runtime_error("Geracao mudou; publicacao recusada");
            target_file.publish();cipher_file.publish();
            if(rx_salt_generation_id(after.data())!=generation || before!=after)
                throw std::runtime_error("Geracao mudou; publicacao nao confirmada");
            target_file.retain();cipher_file.retain();
            std::cout<<"Arquivo cifrado criado. Target secreto salvo separadamente.\n";return 0;
        }
        if(command=="info"||command=="unlock"){
            if(command=="info")args.allow({"--in"},false);
            else args.allow({"--in","--out","--key","--key-share","--target"});
            std::unique_ptr<rxplatform::DmaWatch> output_watch;
            auto output_check=[&](){if(stopped)throw std::runtime_error("Operacao interrompida");output_watch->check();};
            if(command=="unlock"){output_watch.reset(new rxplatform::DmaWatch());output_check();}
            Secrets s;
            std::unique_ptr<VolatileDestination> plain_destination;
            if(command=="unlock"){
                plain_destination.reset(new VolatileDestination(args.get("--out")));
                read_operation_key(args,s.key,output_check);
                read_secret(args.get("--target"),s.target,"O target",output_check);
            }
            if(command=="info"){
                const auto e=cifra::Envelope::parse(read_file(args.get("--in"),cifra::MAX_ENVELOPE));
                std::cout<<"Formato: RXCIFR"<<e.version<<"\nCifra: "<<(e.version==cifra::AES_EXPANSION_FORMAT_VERSION?CLI_VERSION:e.version==cifra::WIDE_FORMAT_VERSION?"v0.18":"legada")<<", estado 1280 bytes, 320 rodadas Feistel\nBlocos/IV: 1024 bytes\nArgon2id: 1048576 KiB, t=4, p="<<e.policy.lanes<<", cache p="<<e.policy.cache_lanes<<", secret=pepper, AD=cabecalho; "<<(e.version!=cifra::FORMAT_VERSION?"ChaCha20 + HMAC-SHA512/256 externo":"AES-256-GCM externo")<<"\nEpoca declarada: "<<e.policy.epoch<<(e.padded?"\nBytes com padding: ":"\nBytes originais: ")<<e.plain_size<<"\nMetadados ainda nao autenticados.\n";return 0;
            }
            if(stopped)return 130;
            cifra::Access access;SecretBytes plain;
            const auto e=[&](){
                auto input=read_file(args.get("--in"),cifra::MAX_ENVELOPE,output_check);
                if(cifra::wav::is_riff(input))
                    return cifra::Envelope::parse(cifra::wav::unpack(input,s.key,s.target,access.pepper(),output_check));
                return cifra::Envelope::parse(input);
            }();
            if(!cifra::unlock(e,s.key,s.target,plain.value,access,true,output_check)){
                std::cerr<<"Falha de autenticacao\n";return stopped?130:2;
            }
            if(stopped)return 130;
            output_check();
            VolatilePendingFile plain_file(*plain_destination,plain.value.data(),plain.value.size(),output_check);
            plain_file.publish();plain_file.retain();
            std::cout<<"DESCRIPTOGRAFADO em ramfs.\n";return 0;
        }
        throw std::invalid_argument("Comando desconhecido; use --help");
    }catch(const cifra::output::VolatileOutputError& ex) {
        std::cerr<<"Erro: "<<ex.what()<<"\n";return stopped?130:1;
    }catch(const std::exception& ex){
        if(argc>1&&(std::string(argv[1])=="unlock"||(std::string(argv[1])=="opaque-unpack"||std::string(argv[1])=="pq-key-unwrap"))){std::cerr<<"Falha de autenticacao\n";return stopped?130:2;}
        std::cerr<<"Erro: "<<ex.what()<<"\n";return stopped?130:1;
    }
}

int main(int argc,char** argv){
    if(rx_security_require_no_new_privs()){
        std::cerr<<"Erro: NO_NEW_PRIVS obrigatorio nao foi ativado/verificado\n";return 2;
    }
    if(rx_security_disable_dumps()){
        std::cerr<<"Erro: "<<rx_security_error()<<'\n';return 1;
    }
    if(!cifra::integrity::verify_before_secret()){
        // Fail before secrets exist. No signal, dump or cleanup bypass.
        std::cerr<<"Erro: integridade do executavel nao verificada\n";return 74;
    }
    // Help/version contain no secrets and remain available to diagnose setup.
    if(argc<2||std::string(argv[1])=="--help"||std::string(argv[1])=="help"||std::string(argv[1])=="--version"||std::string(argv[1])=="--platform-check"||std::string(argv[1])=="--attestation-check"||std::string(argv[1])=="--cet-check"||std::string(argv[1])=="--roughtime-check")
        return run_main(argc,argv);
    try {
        if(std::string(argv[1])=="--prepare-sleep"){
            if(argc!=3)throw std::invalid_argument("Uso: randomx-cifra --prepare-sleep PID");
            const auto id=epoch_number(argv[2]);
            if(id>INT32_MAX)throw std::invalid_argument("PID invalido");
            cifra::power::request_cleanup(static_cast<pid_t>(id));
            std::cout<<"Limpeza confirmada; a operacao nao sera retomada.\n";return 0;
        }
        cifra::cet::require_locked_shadow_stack();
        cifra::swapguard::require_no_swap();
        const auto platform=cifra::platform::inspect();
        const bool guest=platform==cifra::platform::Status::AdvertisedGuest;
        if(!guest&&platform!=cifra::platform::Status::Admitted)
            throw std::runtime_error(cifra::platform::description(platform));
        cifra::snp::require_debug_clear();
        rxargon::require_indirect_branch_mitigation();
        rxargon::require_branch_history_policy();
        rxsecure::require();
        if(guest)cifra::snp::require_guest();
        else {
            if(cifra::snp::guest_policy_installed())
                throw std::runtime_error("Politica provisionada exige convidado SEV-SNP atestado");
            cifra::memenc::require_active();
        }
        cifra::cet::SignalStack main_signals;
        cifra::cet::install_cancellation(interrupt);
        cifra::cet::install_trap_guard();
        cifra::power::Guard power_operation(stopped);
        int result=1;
        rxsecure::Thread operation([&](){
            cifra::cet::require_locked_shadow_stack();
            cifra::swapguard::require_no_swap();
            cifra::cet::SignalStack operation_signals;
            cifra::snp::require_debug_clear();
            result=run_main(argc,argv);
        },2*1024*1024);
        operation.join();
        power_operation.finish_after_cleanup();
        return result;
    } catch(const std::exception& ex) {
        if(argc>1&&(std::string(argv[1])=="unlock"||(std::string(argv[1])=="opaque-unpack"||std::string(argv[1])=="pq-key-unwrap"))){std::cerr<<"Falha de autenticacao\n";return 2;}
        std::cerr<<"Erro: "<<ex.what()<<"\n";return 1;
    }
}
