#include "padding_payload.hpp"
#include "power_guard.hpp"
#include "power_cancel.hpp"
#include "cifra.hpp"
#include "iv_journal.hpp"
#include "remote_random.hpp"
#include "salt.hpp"
#include "memory_pool.hpp"
#include "dma_watch.hpp"
#include "pending_file.hpp"
#include "wav_envelope.hpp"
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
volatile std::sig_atomic_t stopped=0;
void interrupt(int){stopped=1;}
bool stop_requested(){return stopped||cifra::power::cancelled().load(std::memory_order_acquire);}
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
void write_new(const std::string& path,const uint8_t* data,size_t size,const Check& check={}){
    PendingFile file(path,data,size,check);file.publish();file.retain();
}
struct Args {
    std::map<std::string,std::string> values;
    bool portable=false;
    Args(int argc,char** argv){
        for(int i=2;i<argc;++i){std::string a=argv[i];
            if(a=="--portable"){if(portable)throw std::invalid_argument("Opcao duplicada");portable=true;continue;}
            if(a.size()<3||a.substr(0,2)!="--"||i+1==argc||values.count(a))throw std::invalid_argument("Opcao invalida ou sem valor: "+a);
            values[a]=argv[++i];
        }
    }
    bool has(const char* k)const{return values.count(k)!=0;}
    const std::string& get(const char* k)const{auto i=values.find(k);if(i==values.end())throw std::invalid_argument(std::string("Falta ")+k);return i->second;}
    void allow(std::initializer_list<const char*> names,bool use_portable=true)const{
        std::set<std::string> accepted;for(auto s:names)accepted.insert(s);
        for(auto& p:values)if(!accepted.count(p.first))throw std::invalid_argument("Opcao desconhecida: "+p.first);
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
rxsecure::Array<uint8_t,32> read_pepper_pipe(const std::string& value,const Check& check={}){
    check_input(check);
    uint64_t raw=epoch_number(value,true);if(raw>INT32_MAX)throw std::invalid_argument("Descritor invalido");
    int fd=int(raw);struct stat st{};
    if(fstat(fd,&st)||(!S_ISFIFO(st.st_mode)&&!S_ISSOCK(st.st_mode)))
        throw std::runtime_error("Pepper deve chegar por pipe/socket de um cofre separado, nao arquivo/argv/ambiente");
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(30);
    auto wait_for_input=[&](){
        for(;;){
            check_input(check);
            auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();
            if(stop_requested()||remaining<=0)throw std::runtime_error("Pepper indisponivel");
            pollfd wait{fd,POLLIN,0};int ready=::poll(&wait,1,int(std::min<int64_t>(remaining,100)));
            const int poll_error=errno;
            check_input(check);
            if(ready<0&&poll_error==EINTR)continue;
            if(ready==0)continue;
            if(ready<0||(wait.revents&(POLLERR|POLLNVAL)))throw std::runtime_error("Pepper indisponivel");
            return;
        }
    };
    rxsecure::Array<uint8_t,32> pepper;size_t done=0;
    while(done<pepper.size()){
        wait_for_input();
        ssize_t n=::read(fd,pepper.data()+done,pepper.size()-done);
        const int read_error=errno;
        check_input(check);
        if(n<0&&read_error==EINTR)continue;if(n<=0)throw std::runtime_error("Pepper deve conter 32 bytes");done+=size_t(n);
    }
    wait_for_input();rxsecure::Array<uint8_t,1> extra;ssize_t trailing;
    do{check_input(check);trailing=::read(fd,extra.data(),1);}while(trailing<0&&errno==EINTR&&!stop_requested());
    check_input(check);
    if(stop_requested()||trailing!=0){throw std::runtime_error("Pepper deve conter exatamente 32 bytes e EOF");}
    return pepper;
}
constexpr const char* cipher_version="v0.17";
constexpr const char* container_format="RXCIFR15";
void identify(){
    std::cout<<"RandomX-Cifra "<<cipher_version<<" | "<<container_format<<" | WAV\n";
}
void help(){identify();std::cout<<R"(

  authority-gen --secret-out autoridade.key --public-out autoridade.pub
  policy-sign --authority-key autoridade.key --epoch N --out politica.bin [--lanes N]
  security-init --authority-public autoridade.pub --policy politica.bin --pepper-fd FD
  policy-advance --policy nova-politica.bin

  keygen --in minha-chave.txt --out chave.bin
  saltgen --out salt.bin
  ivgen --out iv-central-dia.bin
  iv-derive --central-iv iv-central-dia.bin --day YYYY-MM-DD
            --group ID --user ID --out usuario.iv
  seal --in original --out segredo.rxc --key chave.bin --target-out segredo.target
       --iv-user usuario.iv --iv-state contadores.ivlog
       [--salt salt.bin] [--block bloco.bin] [--cover-wav original.wav] [--portable]
  unlock --in segredo.rxc|audio.wav --out recuperado --key chave.bin --target segredo.target
         [--portable]
  info --in arquivo.rxc

Tres niveis: IV central diario -> IV de grupo -> IV de usuario.
ivgen obtem o IV central diario de 1024 bytes via HTTPS de csprng.xyz.
seal exige a ficha derivada e reserva um contador persistente por arquivo.
O contador nao e um quarto nivel. Preserve o mesmo estado para cada ficha.
IV e bloco completo possuem 1024 bytes. O contador inteiro e big-endian.
Gerador: XOR -> mistura BlaMka RFC -> Feistel 320 rodadas -> XOR com R.
As metades Feistel possuem 512 bytes. A cauda do arquivo usa os bytes necessarios.
Autenticacao Argon2id, sem GHASH. Nao e GCM padrao. Arvore baseada na topologia
RFC 2627, nao seu protocolo completo de KEKs.
Um unico fluxo: chave + salt -> BLAKE2b/H' -> XOR -> estado -> RandomX ->
compara target secreto -> Argon2id/KDK -> HKDF-Expand -> autentica -> CTR.
HKDF usa HMAC-BLAKE2b-512 e separa DEK (1280 bytes) e chave MAC (32 bytes).
KDK e destruida antes da cifra de dados; DEK nunca e entrada do Argon2id.
Chave ativa, KDK, DEK, chave MAC e mascaras usam dois fragmentos XOR na RAM.
A chave tem 1280 bytes. O target de 1280 bytes e gerado durante seal, salvo
separadamente com permissao 0600 e nunca exibido. Guarde ambos em segredo.
O salt tem 1280 bytes, e concatenado com a chave em campos de
tamanho explicito antes do BLAKE2b. No cabecalho RXCIFR15 e protegido por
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
--prepare-sleep PID cancela a operacao local e espera a confirmacao de limpeza.
--portable seleciona interpretador e AES por software, com o mesmo protocolo.
Arquivos: ate 64 MiB. Saidas novas, sem sobrescrita. Nao ha busca publica.
seal adiciona padding aleatorio via HTTPS; unlock remove o padding sem rede.
seal --cover-wav original.wav aplica o envelope do WAV PCM ao RXCIFR15.
unlock aceita RXCIFR15 ou WAV integrado com os mesmos --key e --target.
O WAV usa subchaves distintas e o pepper; ver README-WAV-28.md.
O IV efetivo e o contexto publico ficam no .rxc; a raiz diaria nao e gravada nele.
Pool: um bucket de 1 GiB, orcamento de 2 GiB, teto de 70%, fila de ate 60s.
Uma operacao pesada por UID. Requer cgroup v2 visivel. Nao garante ausencia de OOM.
RXCIFR01/02/03/04/05/06/07/08/09/10 requerem a versao correspondente para recuperacao.
Fichas e diarios anteriores sao incompativeis: crie nova raiz de 1024 bytes, ficha e diario.
Exit codes: 0=sucesso, 1=erro, 2=autenticacao invalida, 74=falha fatal de protecao/limpeza, 130=interrompido.
)";}
}
static int run_main(int argc,char** argv){
    if(std::signal(SIGINT,interrupt)==SIG_ERR||std::signal(SIGTERM,interrupt)==SIG_ERR||
       std::signal(SIGPWR,interrupt)==SIG_ERR){
        std::cerr<<"Erro: cancelamento cooperativo indisponivel\n";return 1;
    }
    try{
        if(argc<2||std::string(argv[1])=="--help"||std::string(argv[1])=="help"){help();return 0;}
        std::string command=argv[1];
        if(command=="--version"){identify();return 0;}
        if(command=="--security-check"){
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
        if(command=="authority-gen"){
            args.allow({"--secret-out","--public-out"},false);
            const auto& secret=args.get("--secret-out");const auto& pub=args.get("--public-out");
            if(secret==pub)throw std::invalid_argument("Use saidas separadas");
            ensure_new(secret);ensure_new(pub);
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stop_requested())throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            auto keys=cifra::authority_generate();
            output_check();
            PendingFile s(secret,keys.secret.data(),keys.secret.size(),output_check),p(pub,keys.pub.data(),keys.pub.size(),output_check);
            s.publish();p.publish();s.retain();p.retain();
            std::cout<<"Autoridade criada. Mantenha a chave de assinatura fora do host de dados.\n";return 0;
        }
        if(command=="policy-sign"){
            args.allow({"--authority-key","--epoch","--out","--lanes"},false);ensure_new(args.get("--out"));
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stop_requested())throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            rxsecure::Array<uint8_t,32> seed;read_secret(args.get("--authority-key"),seed,"A chave Ed25519",output_check);
            uint64_t lanes=args.has("--lanes")?epoch_number(args.get("--lanes")):0;
            if(lanes>64)throw std::invalid_argument("Perfil suporta 1 a 64 nucleos fisicos");
            auto p=cifra::sign_policy(epoch_number(args.get("--epoch")),seed,uint32_t(lanes));output_check();auto bytes=p.serialize();
            PendingFile policy_file(args.get("--out"),bytes.data(),bytes.size(),output_check);
            policy_file.publish();policy_file.retain();std::cout<<"Politica assinada criada.\n";return 0;
        }
        if(command=="security-init"){
            args.allow({"--authority-public","--policy","--pepper-fd"},false);
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stop_requested())throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            rxsecure::Array<uint8_t,32> pub;read_secret(args.get("--authority-public"),pub,"A chave publica",output_check);
            auto policy=cifra::Policy::parse(read_file(args.get("--policy"),cifra::POLICY_SIZE,output_check));
            auto pepper=read_pepper_pipe(args.get("--pepper-fd"),output_check);output_check();cifra::provision(pub,policy,pepper);
            std::cout<<"Pepper e politica provisionados no kernel. Preserve o pepper no cofre separado para reprovisionar apos reboot.\n";return 0;
        }
        if(command=="policy-advance"){
            args.allow({"--policy"},false);
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stop_requested())throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            auto policy=cifra::Policy::parse(read_file(args.get("--policy"),cifra::POLICY_SIZE,output_check));
            output_check();cifra::advance_policy(policy);std::cout<<"Piso de epoca avancado para "<<policy.epoch<<". Arquivos abaixo deste piso nao serao abertos.\n";return 0;
        }
        if(command=="keygen"){
            args.allow({"--in","--out"},false);ensure_new(args.get("--out"));
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stop_requested())throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            SecretBytes chosen;chosen.value=read_file(args.get("--in"),1280,output_check);
            if(chosen.value.empty())throw std::invalid_argument("A chave escolhida deve ter de 1 a 1280 bytes");
            cifra::Key key;std::copy(chosen.value.begin(),chosen.value.end(),key.begin());
            cifra::remote::fill(key.data()+chosen.value.size(),key.size()-chosen.value.size(),&stopped,output_check);
            if(stop_requested())return 130;
            output_check();write_new(args.get("--out"),key.data(),key.size(),output_check);std::cout<<"Chave de 1280 bytes criada: entrada preservada + complemento aleatorio da API. Guarde este .bin completo.\n";return 0;
        }
        if(command=="ivgen"){
            args.allow({"--out"},false);ensure_new(args.get("--out"));
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stop_requested())throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            cifra::IV iv{};cifra::remote::fill(iv.data(),iv.size(),&stopped,output_check);
            if(stop_requested())return 130;
            output_check();write_new(args.get("--out"),iv.data(),iv.size(),output_check);std::cout<<"IV central de 1024 bytes criado; selecione-o ao derivar os IVs do dia.\n";return 0;
        }
        if(command=="saltgen"){
            args.allow({"--out"},false);ensure_new(args.get("--out"));
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stop_requested())throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            cifra::Salt salt{};cifra::remote::fill(salt.data(),salt.size(),&stopped,output_check);
            if(stop_requested())return 130;
            output_check();salt=cifra::hybrid_salt(salt,0,0,0,0,true);
            output_check();write_new(args.get("--out"),salt.data(),salt.size(),output_check);std::cout<<"Seed de salt de 1280 bytes: API + CSPRNG local + BLAKE2b; use um salt novo por arquivo.\n";return 0;
        }
        if(command=="iv-derive"){
            args.allow({"--central-iv","--day","--group","--user","--out"},false);
            ensure_new(args.get("--out"));
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stop_requested())throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            cifra::IV central{};read_secret(args.get("--central-iv"),central,"O IV central",output_check);
            uint32_t day=cifra::parse_day(args.get("--day"));
            uint32_t group=identifier(args.get("--group")),user=identifier(args.get("--user"));
            std::cerr<<"Derivando a arvore diaria: central -> grupo -> usuario...\n";
            auto assignment=cifra::derive_user_iv(central,day,group,user);
            if(stop_requested())return 130;
            auto data=assignment.serialize();output_check();write_new(args.get("--out"),data.data(),data.size(),output_check);
            std::cout<<"Ficha individual criada para "<<args.get("--day")<<", grupo "<<group<<", usuario "<<user<<".\n";return 0;
        }
        if(command=="seal"){
            args.allow({"--in","--out","--key","--target-out","--iv-user","--iv-state","--salt","--block","--cover-wav"});
            const auto& output=args.get("--out");const auto& target_path=args.get("--target-out");
            if(output==target_path)throw std::invalid_argument("Ciphertext e target precisam de arquivos separados");
            const auto& state_path=args.get("--iv-state");
            for(const auto* name:{"--in","--out","--key","--target-out","--iv-user"})
                if(state_path==args.get(name))throw std::invalid_argument("O estado dos IVs precisa de um caminho separado");
            for(const auto* name:{"--salt","--block","--cover-wav"})
                if(args.has(name)&&state_path==args.get(name))throw std::invalid_argument("O estado dos IVs precisa de um caminho separado");
            ensure_new(output);ensure_new(target_path);
            rxplatform::DmaWatch output_watch;
            auto output_check=[&](){if(stop_requested())throw std::runtime_error("Operacao interrompida");output_watch.check();};
            output_check();
            cifra::Access access;
            auto assignment=cifra::IvAssignment::parse(read_file(args.get("--iv-user"),cifra::IV_ASSIGNMENT_SIZE,output_check));
            cifra::Envelope e;Secrets s;read_secret(args.get("--key"),s.key,"A chave",output_check);
            SecretBytes plain;plain.value=read_file(args.get("--in"),cifra::MAX_PLAIN,output_check);
            const size_t padded_size=cifra::padding::size_for(plain.value.size(),cifra::MAX_PLAIN);
            cifra::Bytes cover;
            if(args.has("--cover-wav")){
                cover=read_file(args.get("--cover-wav"),cifra::wav::max_cover,output_check);
                cifra::wav::require_capacity(cover,padded_size+cifra::HEADER_SIZE+48,output_check);
            }
            if(args.has("--salt"))read_secret(args.get("--salt"),e.salt,"O salt",output_check);
            else cifra::remote::fill(e.salt.data(),e.salt.size(),&stopped,output_check);
            if(args.has("--block")){SecretBytes b;b.value=read_file(args.get("--block"),cifra::MAX_PLAIN,output_check);e.challenge=cifra::hash("RXC/CHALLENGE/v15",b.value.data(),b.value.size());}
            else random_bytes(e.challenge.data(),e.challenge.size());
            {
                rxsecure::Array<uint8_t,cifra::padding::block_size> random_padding;
                cifra::remote::fill(random_padding.data(),random_padding.size(),&stopped,output_check);
                output_check();
                cifra::padding::append(plain.value,random_padding.data(),random_padding.size(),cifra::MAX_PLAIN);
                e.padded=true;
            }
            if(stop_requested())return 130;
            output_check();
            uint32_t sequence=cifra::reserve_sequence(state_path,assignment,output_check);
            std::cerr<<"IV reservado (contador "<<sequence<<") -> chave + salt -> BLAKE2b/H' -> XOR -> RandomX -> target -> CTR...\n";
            e=cifra::seal(e,s.key,plain.value,s.target,assignment,sequence,access,args.portable);
            if(stop_requested())return 130;
            output_check();
            auto encoded=e.serialize();
            if(!cover.empty())
                encoded=cifra::wav::pack(std::move(cover),encoded,s.key,s.target,access.pepper(),output_check);
            PendingFile target_file(target_path,s.target.data(),s.target.size(),output_check);
            PendingFile cipher_file(output,encoded.data(),encoded.size(),output_check);
            if(stop_requested())return 130;
            target_file.publish();cipher_file.publish();output_check();target_file.retain();cipher_file.retain();
            std::cout<<"Arquivo cifrado criado. Target secreto salvo separadamente.\n";return 0;
        }
        if(command=="info"||command=="unlock"){
            if(command=="info")args.allow({"--in"},false);
            else args.allow({"--in","--out","--key","--target"});
            std::unique_ptr<rxplatform::DmaWatch> output_watch;
            auto output_check=[&](){if(stop_requested())throw std::runtime_error("Operacao interrompida");output_watch->check();};
            if(command=="unlock"){output_watch.reset(new rxplatform::DmaWatch());output_check();}
            Secrets s;
            if(command=="unlock"){
                ensure_new(args.get("--out"));
                read_secret(args.get("--key"),s.key,"A chave",output_check);
                read_secret(args.get("--target"),s.target,"O target",output_check);
            }
            if(command=="info"){
                auto e=cifra::Envelope::parse(read_file(args.get("--in"),cifra::MAX_ENVELOPE));
                std::cout<<"Formato: "<<container_format<<"\nCifra: "<<cipher_version<<", estado 1280 bytes, 320 rodadas Feistel\nBlocos/IV: 1024 bytes\nArgon2id: 1048576 KiB, t=4, p="<<e.policy.lanes<<", cache p="<<e.policy.cache_lanes<<", secret=pepper, AD=cabecalho; AES-256-GCM externo\nEpoca declarada: "<<e.policy.epoch<<(e.padded?"\nBytes com padding: ":"\nBytes originais: ")<<e.plain_size<<"\nMetadados ainda nao autenticados.\n";return 0;
            }
            if(stop_requested())return 130;
            cifra::Access access;SecretBytes plain;
            auto e=[&](){
                auto input=read_file(args.get("--in"),cifra::MAX_ENVELOPE,output_check);
                if(cifra::wav::is_riff(input))
                    return cifra::Envelope::parse(cifra::wav::unpack(input,s.key,s.target,access.pepper(),output_check));
                return cifra::Envelope::parse(input);
            }();
            if(!cifra::unlock(e,s.key,s.target,plain.value,access,args.portable)){
                std::cerr<<"Falha de autenticacao\n";return stop_requested()?130:2;
            }
            if(stop_requested())return 130;
            output_check();
            PendingFile plain_file(args.get("--out"),plain.value.data(),plain.value.size(),output_check);
            plain_file.publish();output_check();plain_file.retain();
            std::cout<<"DESCRIPTOGRAFADO: "<<args.get("--out")<<"\n";return 0;
        }
        throw std::invalid_argument("Comando desconhecido; use --help");
    }catch(const std::exception& ex){
        if(argc>1&&std::string(argv[1])=="unlock"){std::cerr<<"Falha de autenticacao\n";return stop_requested()?130:2;}
        std::cerr<<"Erro: "<<ex.what()<<"\n";return stop_requested()?130:1;
    }
}

int main(int argc,char** argv){
    if(rx_security_require_no_new_privs()){
        std::cerr<<"Erro: NO_NEW_PRIVS obrigatorio nao foi ativado/verificado\n";return 2;
    }
    if(rx_security_disable_dumps()){
        std::cerr<<"Erro: "<<rx_security_error()<<'\n';return 1;
    }
    // Help/version contain no secrets and remain available to diagnose setup.
    if(argc<2||std::string(argv[1])=="--help"||std::string(argv[1])=="help"||std::string(argv[1])=="--version")
        return run_main(argc,argv);
    try {
        if(argc>1&&std::string(argv[1])=="--prepare-sleep"){
            if(argc!=3)throw std::invalid_argument("Uso: randomx-cifra --prepare-sleep PID");
            auto pid=epoch_number(argv[2]);
            if(pid>INT32_MAX)throw std::invalid_argument("PID invalido");
            cifra::power::request_cleanup(static_cast<pid_t>(pid));
            std::cout<<"Limpeza confirmada; a operacao nao sera retomada.\n";
            return 0;
        }
        rxsecure::require();
        std::unique_ptr<cifra::power::Guard> power;
        if(std::string(argv[1])!="info") power.reset(new cifra::power::Guard(cifra::power::cancelled()));
        int result=1;
        rxsecure::Thread operation([&](){result=run_main(argc,argv);},2*1024*1024);
        operation.join();
        if(power)power->finish_after_cleanup();
        return result;
    } catch(const std::exception& ex) {
        if(argc>1&&std::string(argv[1])=="unlock"){std::cerr<<"Falha de autenticacao\n";return 2;}
        std::cerr<<"Erro: "<<ex.what()<<"\n";return 1;
    }
}
