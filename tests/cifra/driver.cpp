#include "cifra.hpp"
#include "iv_journal.hpp"
#include "../../src/argon2id_hash.hpp"
#include "../../src/argon2_generator.hpp"
#include "../../src/virtual_machine.hpp"
#include "../../src/randomx.h"
#include "../../src/wide_state.hpp"
#include <iostream>
#include <string>
#include <stdexcept>
#include <algorithm>

static cifra::Bytes unhex(const std::string& s){
    if(s.size()%2)throw std::invalid_argument("hex");cifra::Bytes out;
    auto digit=[](char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;throw std::invalid_argument("hex");};
    for(size_t i=0;i<s.size();i+=2)out.push_back(uint8_t(16*digit(s[i])+digit(s[i+1])));return out;
}
static void print(const uint8_t* p,size_t n){const char* h="0123456789abcdef";for(size_t i=0;i<n;++i)std::cout<<h[p[i]>>4]<<h[p[i]&15];std::cout<<'\n';}
int main(int argc,char** argv){try{
    if(argc==5&&std::string(argv[1])=="split-blake"){
        auto data=unhex(argv[2]);size_t step=std::stoul(argv[4]);if(!step)throw std::invalid_argument("step");
        rxsecure::Split input(data.size());input.capture(data.data(),data.size());
        rxsecure::SplitBlake hash(std::stoul(argv[3]));
        for(size_t at=0;at<input.size();at+=step)hash.update(input,at,std::min(step,input.size()-at));
        auto out=hash.finish();print(out.data(),out.size());return 0;
    }
    if(argc==5&&std::string(argv[1])=="hkdf"){
        auto key=unhex(argv[2]),info=unhex(argv[3]);rxsecure::Split prk(key.size());prk.capture(key.data(),key.size());
        auto out=rxsecure::hkdf_expand(prk,info.data(),info.size(),std::stoul(argv[4]));
        cifra::Bytes test(out.size());for(size_t i=0;i<test.size();++i)test[i]=out.share_a()[i]^out.share_b()[i];
        print(test.data(),test.size());return 0;
    }
    if(argc==4&&std::string(argv[1])=="partition"){
        auto key=unhex(argv[2]),info=unhex(argv[3]);rxsecure::Split kdk(key.size());kdk.capture(key.data(),key.size());
        auto keys=rxsecure::partition_keys(std::move(kdk),info.data(),info.size());
        if(kdk.size()!=0)throw std::runtime_error("KDK ownership retained");
        for(auto* s:{&keys.dek,&keys.mac,&keys.aead}){
            cifra::Bytes test(s->size());for(size_t i=0;i<test.size();++i)test[i]=s->share_a()[i]^s->share_b()[i];print(test.data(),test.size());
        }
        return 0;
    }
    if(argc==6&&std::string(argv[1])=="split-argon"){
        auto data=unhex(argv[2]),salt=unhex(argv[3]),key=unhex(argv[4]);
        rxsecure::Split secret(key.size());secret.capture(key.data(),key.size());cifra::Hash out;
        rxargon::derive(data.data(),data.size(),salt.data(),salt.size(),out.data(),out.size(),std::stoul(argv[5]),cifra::PASSES,4,nullptr,0,&secret);
        print(out.data(),out.size());return 0;
    }
    if(argc==4&&std::string(argv[1])=="hprime"){
        auto input=unhex(argv[2]);auto out=cifra::blake_long(input.data(),input.size(),std::stoul(argv[3]));
        print(out.data(),out.size());return 0;
    }
    if(argc==3&&std::string(argv[1])=="permute"){
        auto input=unhex(argv[2]);if(input.size()!=1024)throw std::invalid_argument("length");
        cifra::Block b;std::copy(input.begin(),input.end(),b.begin());auto out=cifra::permute1024(b);
        print(out.data(),out.size());return 0;
    }
    if(argc==4&&std::string(argv[1])=="compress"){
        auto x=unhex(argv[2]),y=unhex(argv[3]);if(x.size()!=1024||y.size()!=1024)throw std::invalid_argument("length");
        cifra::Block a,b;std::copy(x.begin(),x.end(),a.begin());std::copy(y.begin(),y.end(),b.begin());
        auto out=cifra::compress1024(a,b);print(out.data(),out.size());return 0;
    }
    if(argc==4&&std::string(argv[1])=="initial"){
        auto k=unhex(argv[2]),s=unhex(argv[3]);if(k.size()!=1280||s.size()!=1280)throw std::invalid_argument("length");
        cifra::SecretKey key(1280);key.capture(k.data(),k.size());cifra::Salt salt;std::copy(s.begin(),s.end(),salt.begin());
        auto out=cifra::initial_state(key,salt);print(out.data(),out.size());return 0;
    }
    if(argc==4&&std::string(argv[1])=="stream"){
        auto k=unhex(argv[2]),x=unhex(argv[3]);if(k.size()!=1280||x.size()!=1024)throw std::invalid_argument("length");
        cifra::SecretKey key(1280);key.capture(k.data(),k.size());cifra::Block b;std::copy(x.begin(),x.end(),b.begin());
        cifra::Cipher cipher(key);auto out=cipher.stream(b);print(out.data(),out.size());return 0;
    }

    if(argc==10&&std::string(argv[1])=="wide-argon"){
        auto data=unhex(argv[3]),context=unhex(argv[4]);
        if(data.size()!=rxwide::STATE_BYTES)throw std::invalid_argument("wide length");
        rxwide::State input;std::copy(data.begin(),data.end(),input.begin());
        const std::string direction=argv[5];
        if(direction!="forward"&&direction!="inverse")throw std::invalid_argument("direction");
        auto result=rxwide::argon(input,argv[2],context.data(),context.size(),direction=="inverse",
                std::stoul(argv[6]),std::stoul(argv[7]),std::stoul(argv[8]));
        if(std::string(argv[9])!="test")throw std::invalid_argument("test marker");
        print(result.data(),result.size());return 0;
    }
    if(argc==6&&std::string(argv[1])=="wide-randomx"){
        auto data=unhex(argv[2]),context=unhex(argv[3]);
        if(data.size()!=rxwide::STATE_BYTES)throw std::invalid_argument("wide length");
        rxwide::State input;std::copy(data.begin(),data.end(),input.begin());
        const std::string direction=argv[4],engine=argv[5];
        if(direction!="forward"&&direction!="inverse")throw std::invalid_argument("direction");
        if(engine!="portable"&&engine!="native")throw std::invalid_argument("engine");
        auto result=rxwide::randomx(input,context.data(),context.size(),engine=="portable",direction=="inverse");
        print(result.data(),result.size());return 0;
    }
    if(argc==5&&std::string(argv[1])=="ctr"){
        auto material=unhex(argv[2]),iv=unhex(argv[3]),input=unhex(argv[4]);
        if(material.size()!=1280||iv.size()!=1024)throw std::invalid_argument("CTR lengths");
        cifra::SecretKey m(1280);m.capture(material.data(),material.size());
        cifra::IV v;std::copy(iv.begin(),iv.end(),v.begin());cifra::Cipher cipher(m);
        auto result=cifra::ctr(cipher,v,input);print(result.data(),result.size());return 0;
    }
    if(argc==4&&std::string(argv[1])=="reserve"){
        auto assignment=cifra::IvAssignment::parse(unhex(argv[3]));
        std::cout<<cifra::reserve_sequence(argv[2],assignment,[](){})<<'\n';return 0;
    }
    if(argc==4&&std::string(argv[1])=="iv"){
        auto a=cifra::IvAssignment::parse(unhex(argv[2]));
        uint64_t seq=std::stoull(argv[3]);if(seq>UINT32_MAX)throw std::invalid_argument("sequence");
        auto iv=cifra::message_iv(a,uint32_t(seq));print(iv.data(),iv.size());return 0;
    }
    if(argc==5&&std::string(argv[1])=="ahash"){
        auto data=unhex(argv[3]);cifra::Bytes out(std::stoul(argv[4]));
        rxargon::hash(argv[2],data.data(),data.size(),out.data(),out.size());print(out.data(),out.size());return 0;
    }
    if(argc==6&&std::string(argv[1])=="akeyed"){
        auto data=unhex(argv[3]),key=unhex(argv[4]);cifra::Bytes out(std::stoul(argv[5]));
        rxargon::keyed_hash(argv[2],data.data(),data.size(),key.data(),key.size(),out.data(),out.size());print(out.data(),out.size());return 0;
    }
    if(argc==3&&std::string(argv[1])=="generator"){
        auto seed=unhex(argv[2]);randomx::Argon2Generator gen(seed.data(),seed.size());cifra::Bytes out(65540);
        for(auto& b:out)b=gen.getByte();print(out.data(),out.size());return 0;
    }
    if(argc==4&&std::string(argv[1])=="commit"){
        auto data=unhex(argv[2]),value=unhex(argv[3]);if(value.size()!=32)throw std::invalid_argument("commit length");cifra::Hash out{};
        randomx_calculate_commitment(data.data(),data.size(),value.data(),out.data());print(out.data(),out.size());return 0;
    }
    if(argc==4&&(std::string(argv[1])=="rxtrace"||std::string(argv[1])=="masktrace")){
        auto key=unhex(argv[2]),input=unhex(argv[3]);
        auto* cache=randomx_alloc_cache(RANDOMX_FLAG_DEFAULT);if(!cache)throw std::runtime_error("cache");
        randomx_init_cache(cache,key.data(),key.size());auto* vm=randomx_create_vm(RANDOMX_FLAG_DEFAULT,cache,nullptr);
        if(!vm){randomx_release_cache(cache);throw std::runtime_error("vm");}
        alignas(16) uint64_t state[8];rxargon::hash("RXC/INPUT/v4",input.data(),input.size(),state,sizeof(state));
        print(reinterpret_cast<uint8_t*>(state),sizeof(state));vm->initScratchpad(state);vm->resetRoundingMode();
        for(unsigned i=0;i<RANDOMX_PROGRAM_COUNT-1;++i){
            vm->run(state);print(reinterpret_cast<const uint8_t*>(vm->getRegisterFile()),sizeof(randomx::RegisterFile));
            rxargon::hash("RXC/CHAIN/v4",vm->getRegisterFile(),sizeof(randomx::RegisterFile),state,sizeof(state));
            print(reinterpret_cast<uint8_t*>(state),sizeof(state));
        }
        vm->run(state);cifra::Bytes out(std::string(argv[1])=="masktrace"?RANDOMX_MASK_SIZE:RANDOMX_HASH_SIZE);vm->getFinalResult(out.data(),out.size());
        print(reinterpret_cast<const uint8_t*>(vm->getRegisterFile()),sizeof(randomx::RegisterFile));print(out.data(),out.size());
        randomx_destroy_vm(vm);randomx_release_cache(cache);return 0;
    }
    if(argc==4&&(std::string(argv[1])=="randomx"||std::string(argv[1])=="mask")){
        auto key=unhex(argv[2]),input=unhex(argv[3]);cifra::Bytes out(std::string(argv[1])=="mask"?RANDOMX_MASK_SIZE:RANDOMX_HASH_SIZE);
        auto* cache=randomx_alloc_cache(RANDOMX_FLAG_DEFAULT);
        if(!cache)throw std::runtime_error("RandomX allocation");
        randomx_init_cache(cache,key.data(),key.size());
        auto* vm=randomx_create_vm(RANDOMX_FLAG_DEFAULT,cache,nullptr);
        if(!vm){randomx_release_cache(cache);throw std::runtime_error("RandomX VM");}
        if(std::string(argv[1])=="mask")randomx_calculate_mask(vm,input.data(),input.size(),out.data());
        else randomx_calculate_hash(vm,input.data(),input.size(),out.data());
        randomx_destroy_vm(vm);randomx_release_cache(cache);
        print(out.data(),out.size());return 0;
    }
    if(argc==5&&std::string(argv[1])=="block"){
        auto ks=unhex(argv[2]),p=unhex(argv[3]),c=unhex(argv[4]);
        if(ks.size()!=1280||p.size()!=1024||c.size()!=1024)throw std::invalid_argument("length");
        cifra::SecretKey key(1280);key.capture(ks.data(),ks.size());cifra::Cipher cipher(key);
        for(unsigned i=0;i<cifra::ROUNDS;++i){cifra::RoundKey test;for(unsigned j=0;j<16;++j)test[j]=cipher.round_key_shares().share_a(i*16)[j]^cipher.round_key_shares().share_b(i*16)[j];print(test.data(),16);}
        cifra::Block b;std::copy(p.begin(),p.end(),b.begin());b=cipher.encrypt(b);print(b.data(),b.size());
        std::copy(c.begin(),c.end(),b.begin());b=cipher.decrypt(b);print(b.data(),b.size());return 0;
    }
    if(argc==8&&std::string(argv[1])=="kdf"){
        auto key=unhex(argv[6]),salt=unhex(argv[7]);cifra::Bytes out(std::stoul(argv[5]));
        cifra::argon2id(key.data(),key.size(),salt.data(),salt.size(),out.data(),out.size(),std::stoul(argv[2]),std::stoul(argv[3]),std::stoul(argv[4]));
        print(out.data(),out.size());return 0;
    }
    throw std::invalid_argument("test driver arguments");
}catch(const std::exception& ex){std::cerr<<ex.what()<<'\n';return 1;}}
