#include "remote_random.hpp"
#include "cifra.hpp"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace cifra { namespace remote {
namespace {
[[noreturn]] void invalid() { throw std::runtime_error("Resposta csprng.xyz invalida: JSON/Status/Base64/tamanho inesperado; nenhuma saida criada"); }
bool same(const rxsecure::Bytes& s, const char* text) {
    return s.size()==std::strlen(text) && std::memcmp(s.data(),text,s.size())==0;
}
// Deliberately restricted to the documented flat JSON object. Unknown fields,
// duplicate names, non-ASCII strings and trailing data are rejected.
class Json {
    const rxsecure::Bytes& input_; size_t position_=0;
public:
    explicit Json(const rxsecure::Bytes& input):input_(input){}
    void space() { while(position_<input_.size() && (input_[position_]==' ' || input_[position_]=='\t' || input_[position_]=='\r' || input_[position_]=='\n'))++position_; }
    bool take(char c) { space(); if(position_<input_.size() && input_[position_]==c){++position_;return true;}return false; }
    void need(char c) { if(!take(c))invalid(); }
    uint8_t next() { if(position_==input_.size())invalid();return input_[position_++]; }
    bool end() { space();return position_==input_.size(); }
    rxsecure::Bytes string() {
        need('"');rxsecure::Bytes value;
        while(true) {
            uint8_t c=next();if(c=='"')return value;
            if(c=='\\') {
                c=next();
                if(c=='u') {
                    unsigned n=0;
                    for(int i=0;i<4;++i) { uint8_t h=next();unsigned d;
                        if(h>='0'&&h<='9')d=h-'0';else if(h>='a'&&h<='f')d=h-'a'+10;
                        else if(h>='A'&&h<='F')d=h-'A'+10;else {invalid();}
                        n=(n<<4)|d;
                    }
                    if(n<32 || n>126)invalid();c=uint8_t(n);
                } else if(c!='"' && c!='\\' && c!='/')invalid();
            }
            if(c<32 || c>126)invalid();value.push_back(c);
        }
    }
    void status() { space();if(next()!='2'||next()!='0'||next()!='0')invalid(); }
};
int sextet(uint8_t c) {
    if(c>='A'&&c<='Z')return c-'A';if(c>='a'&&c<='z')return c-'a'+26;
    if(c>='0'&&c<='9')return c-'0'+52;if(c=='+')return 62;if(c=='/')return 63;return -1;
}
}
rxsecure::Bytes decode(const rxsecure::Bytes& json,size_t expected) {
    if(expected<1||expected>MAX_BYTES||json.size()>MAX_RESPONSE)invalid();
    Json parser(json);parser.need('{');bool data_seen=false,status_seen=false,time_seen=false;
    rxsecure::Bytes encoded;
    while(true) {
        auto name=parser.string();parser.need(':');
        if(same(name,"Data")) {if(data_seen)invalid();data_seen=true;encoded=parser.string();}
        else if(same(name,"Status")) {if(status_seen)invalid();status_seen=true;parser.status();}
        else if(same(name,"Time")) {if(time_seen)invalid();time_seen=true;parser.string();}
        else invalid();
        if(parser.take('}'))break;parser.need(',');
    }
    if(!parser.end()||!data_seen||!status_seen||encoded.size()!=4*((expected+2)/3))invalid();
    rxsecure::Bytes result;result.reserve(expected);
    for(size_t i=0;i<encoded.size();i+=4) {
        const bool last=i+4==encoded.size();const size_t remaining=expected-result.size();
        int a=sextet(encoded[i]),b=sextet(encoded[i+1]);if(a<0||b<0)invalid();
        if(last&&remaining==1) {
            if(encoded[i+2]!='='||encoded[i+3]!='='||(b&15))invalid();
            result.push_back(uint8_t((a<<2)|(b>>4)));
        } else {
            int c=sextet(encoded[i+2]);if(c<0)invalid();
            if(last&&remaining==2) {
                if(encoded[i+3]!='='||(c&3))invalid();
                result.push_back(uint8_t((a<<2)|(b>>4)));result.push_back(uint8_t((b<<4)|(c>>2)));
            } else {
                int d=sextet(encoded[i+3]);if(d<0)invalid();
                result.push_back(uint8_t((a<<2)|(b>>4)));result.push_back(uint8_t((b<<4)|(c>>2)));result.push_back(uint8_t((c<<6)|d));
            }
        }
    }
    if(result.size()!=expected)invalid();return result;
}
void fill(uint8_t* output,size_t count,const volatile std::sig_atomic_t* stopped) {
    fill(output,count,stopped,std::function<void()>{});
}
void fill(uint8_t* output,size_t count,const volatile std::sig_atomic_t* stopped,const std::function<void()>& check) {
    if(!count)return;
    if(!output||count>MAX_BYTES)throw std::invalid_argument("Pedido csprng.xyz fora do limite");
    auto json=request(count,stopped,check);auto bytes=decode(json,count);
    if(check)check();
    if(stopped&&*stopped)throw std::runtime_error("Geracao interrompida; nenhuma saida criada");
    std::memcpy(output,bytes.data(),count);
}
SealNonces wide_nonces(const volatile std::sig_atomic_t* stopped,
                       const std::function<void()>& check) {
    constexpr auto n=std::tuple_size<rxsecure::WideNonce>::value;
    std::array<uint8_t,2*n> bytes{};
    fill(bytes.data(),bytes.size(),stopped,check);
    SealNonces nonces{};
    std::copy_n(bytes.begin(),n,nonces.root.begin());
    std::copy_n(bytes.begin()+n,n,nonces.kdk.begin());
    return nonces;
}
} }
