// Exercise the actual private KDF and unchecked CTR recovery. Synthetic inputs
// isolate dependence on Y, T and IV; end-to-end RandomX is in pipeline.py.
#include "../../cifra/cifra.cpp"
#include <iostream>
static unsigned checks=0;
static void check(bool ok,const char* name){if(!ok)throw std::runtime_error(name);++checks;std::cout<<"PASS: "<<name<<std::endl;}
static cifra::Bytes inverse(const cifra::Envelope& e,const rxsecure::Split& material){
    cifra::Cipher cipher(material);return cifra::ctr(cipher,e.iv,e.ciphertext);
}
int main(){try{
    cifra::Envelope e;e.plain_size=49;e.day=20260923;e.group=1;e.user=7;e.sequence=0;
    for(size_t i=0;i<e.iv.size();++i)e.iv[i]=uint8_t(17+i);
    for(size_t i=0;i<32;++i)e.challenge[i]=uint8_t(64+i);
    for(size_t i=0;i<e.salt.size();++i)e.salt[i]=uint8_t(i);
    cifra::KeyGuard root;for(size_t i=0;i<root.value.size();++i)root.value[i]=uint8_t(3*i+7);
    cifra::KeyGuard y;for(size_t i=0;i<1280;++i)y.value[i]=uint8_t(5*i+1);
    auto block=cifra::work_block(e);
    cifra::KeyGuard target;target.value=cifra::target_commitment(y.value,block);
    auto material=cifra::cipher_keys(root.value,y.value,target.value,block);
    cifra::Bytes expected(49);for(size_t i=0;i<49;++i)expected[i]=uint8_t(7*i+3);
    cifra::Cipher cipher(material.dek);e.ciphertext=cifra::ctr(cipher,e.iv,expected);
    e.tag=cifra::authentication(e,material.mac,target.value);
    check(inverse(e,material.dek)==expected,"correct material works with target and tag checks removed (positive control)");
    auto wrong_iv=e;wrong_iv.iv[0]^=1;
    check(inverse(wrong_iv,material.dek)!=expected,"changed IV changes actual CTR plaintext even with correct material and no guards");
    auto wrong=[&](const rxsecure::DerivedKeys& m,const cifra::Target& t,const char* name){
        check(inverse(e,m.dek)!=expected,name);
        auto tag=cifra::authentication(e,m.mac,t);check(!cifra::equal(tag.data(),e.tag.data(),32),"same bypass fails authentication");
    };
    auto m=cifra::cipher_keys(root.value,target.value,target.value,block);
    wrong(m,target.value,"stored target cannot replace raw RandomX output in this vector");
    auto changed=target.value;changed[1279]^=1;
    m=cifra::cipher_keys(root.value,y.value,changed,block);
    wrong(m,changed,"changing target byte 1279 changes actual round keys, even with comparison removed");
    auto altered_y=y.value;altered_y[1279]^=1;
    m=cifra::cipher_keys(root.value,altered_y,target.value,block);
    wrong(m,target.value,"changing Y byte 1279 changes actual round keys");
    auto altered_root=root.value;altered_root[1279]^=1;
    m=cifra::cipher_keys(altered_root,y.value,target.value,block);
    wrong(m,target.value,"changing K* byte 1279 changes material");
    auto bytes=e.serialize();
    check(std::search(bytes.begin(),bytes.end(),target.value.begin(),target.value.end())==bytes.end(),"target is absent from envelope");
    check(std::search(bytes.begin(),bytes.end(),y.value.begin(),y.value.end())==bytes.end(),"raw RandomX output is absent from envelope");
    check(std::search(bytes.begin(),bytes.end(),root.value.begin(),root.value.end())==bytes.end(),"K* is absent from envelope");
    m.dek.clear();m.mac.clear();
    std::cout<<"PASS: "<<checks<<" dependency checks (finite vectors; not a security proof)\n";return 0;
}catch(const std::exception& ex){std::cerr<<"FAIL: "<<ex.what()<<'\n';return 1;}}
