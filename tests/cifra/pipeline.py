#!/usr/bin/env python3
"""RXCIFR10: real-cost protocol checks, IV hierarchy and independent oracle."""
import argparse, hashlib, json, os, struct, subprocess, tempfile, time
from pathlib import Path
from argon_reference import argon, A
from verify import initial, ctr_reference
from partition import expand
from wide_reference import wide_argon,wide_randomx,xor

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--binary',default='build-cifra/randomx-cifra')
    ap.add_argument('--driver',default='build-cifra/cifra-test-driver')
    ap.add_argument('--report');ap.add_argument('--examples')
    args=ap.parse_args();binary=str(Path(args.binary).resolve());driver=str(Path(args.driver).resolve())
    checks=[];timings=[]
    def check(ok,name):
        assert ok,name
        checks.append(name);print('PASS: '+name,flush=True)
    with tempfile.TemporaryDirectory(prefix='rxc-v10-',dir=Path.cwd()) as tmp:
        work=Path(tmp)
        def cli(*opts,code=0):
            start=time.monotonic()
            p=subprocess.run([binary,*map(str,opts)],cwd=work,text=True,capture_output=True,timeout=1800)
            assert p.returncode==code,(opts,p.returncode,p.stdout,p.stderr)
            timings.append({'command':str(opts[0]),'seconds':round(time.monotonic()-start,3)})
            return p
        plain=bytes(range(256))*8+b'IV8192 e arvore: teste\x00\xff'
        (work/'plain.bin').write_bytes(plain)
        # Supplied bytes, not a built-in or silently generated IV.
        central=bytes(range(256))*4;(work/'central.bin').write_bytes(central)
        (work/'chosen.bin').write_bytes(os.urandom(1280)) # complete synthetic test key: offline path
        cli('keygen','--in','chosen.bin','--out','key.bin');key=(work/'key.bin').read_bytes()
        check(len(key)==1280 and (work/'key.bin').stat().st_mode&0o777==0o600,'complete test key is imported separately with mode 0600')
        def assignment(day,group,user,name):
            cli('iv-derive','--central-iv','central.bin','--day',day,'--group',group,'--user',user,'--out',name)
            raw=(work/name).read_bytes()
            check(raw[:8]==b'RXIV0010' and len(raw)==1044,f'1044-byte user IV assignment {day}/{group}/{user}')
            return raw
        token=assignment('2026-09-23',1,7,'user.iv')
        other=assignment('2026-09-23',1,8,'other.iv')
        group=assignment('2026-09-23',2,7,'group.iv')
        tomorrow=assignment('2026-09-24',1,7,'tomorrow.iv')
        repeat=assignment('2026-09-23',1,7,'repeat.iv')
        check(token==repeat,'same externally supplied daily IV and path yield identical assignment')
        check(len({v[20:] for v in (token,other,group,tomorrow)})==4,'user, group and daily changes separate derived IVs')
        group_iv=A('RXC/IVGROUP/v10',central+struct.pack('<II',20260923,1),1024)
        user_iv=A('RXC/IVUSER/v10',group_iv+struct.pack('<III',20260923,1,7),1024)
        check(token[20:]==user_iv,'both derivation edges match independent full-cost Argon2id')
        (work/'supplied.salt').write_bytes(os.urandom(1280)) # protocol fixture, no service request
        supplied_salt=(work/'supplied.salt').read_bytes()
        check(len(supplied_salt)==1280,'offline protocol test supplies a complete synthetic salt')
        sealed=cli('seal','--in','plain.bin','--out','secret.rxc','--key','key.bin','--target-out','secret.target','--iv-user','user.iv','--iv-state','state.ivlog','--salt','supplied.salt')
        blob=(work/'secret.rxc').read_bytes();base=blob[:2384];target=(work/'secret.target').read_bytes()
        check(len(target)==1280,'external target contains exactly 1280 bytes')
        check(base[:8]==b'RXCIFR10' and struct.unpack('<4I',base[8:24])==(10,1048576,3,4),'single-protocol v10 header and fixed costs')
        check(struct.unpack('<4I',base[1344:1360])==(20260923,1,7,0) and base[1360:2384]==user_iv,'authenticated IV context contains exactly three hierarchy levels and sequence zero')
        check(len(blob)==2384+len(plain)+32,'CTR ciphertext preserves length and uses no padding')
        info=cli('info','--in','secret.rxc')
        check(target not in blob and target.hex() not in sealed.stdout+sealed.stderr+info.stdout+info.stderr,'target remains external and unprinted')
        check(central not in blob,'daily central IV is not stored in the envelope')
        check(all((work/p).stat().st_mode&0o777==0o600 for p in ('secret.rxc','secret.target','state.ivlog','user.iv')),'all generated files use mode 0600')
        cli('unlock','--in','secret.rxc','--out','portable.bin','--key','key.bin','--target','secret.target','--portable')
        check((work/'portable.bin').read_bytes()==plain,'native encryption and portable decryption agree byte for byte')
        wrong=bytearray(key);wrong[1279]^=1;(work/'wrong.key').write_bytes(wrong)
        cli('unlock','--in','secret.rxc','--out','bad.bin','--key','wrong.key','--target','secret.target',code=2)
        check(not (work/'bad.bin').exists(),'wrong key byte 1279 creates no plaintext')
        wrong_target=bytearray(target);wrong_target[1279]^=1;(work/'wrong.target').write_bytes(wrong_target)
        cli('unlock','--in','secret.rxc','--out','bad.bin','--key','key.bin','--target','wrong.target',code=2)
        check(not (work/'bad.bin').exists(),'wrong target byte 1279 creates no plaintext')
        for name,offset in [('ciphertext',2384),('effective IV last byte',2383),('salt last byte',1311)]:
            bad=bytearray(blob);bad[offset]^=1;(work/'tampered.rxc').write_bytes(bad)
            cli('unlock','--in','tampered.rxc','--out','bad.bin','--key','key.bin','--target','secret.target',code=2)
            check(not (work/'bad.bin').exists(),f'tampered {name} rejected before output')
        cli('unlock','--in','secret.rxc','--out','portable.bin','--key','key.bin','--target','secret.target',code=1)
        check((work/'portable.bin').read_bytes()==plain,'existing plaintext is preserved')
        print('Checking the independent complete protocol equations...',flush=True)
        salt=base[32:1312]
        check(len(salt)==len(key)==1280 and salt==supplied_salt,'entire supplied salt is serialized and matches key length')
        root=initial(key,salt)
        block=b'RXC/BLOCK/v10'+base
        y=wide_randomx(root,block,driver)
        check(len(root)==len(y)==1280,'initial and post-RandomX states have 1280 bytes')
        check(target==A('RXC/TARGET/v10',y+block,1280),'1280-byte target matches independent Argon2id commitment')
        pre=wide_argon(y,'RXC/WIDE-KDK/v10',root+target+block)
        kdk=A('RXC/KDK/v10',pre+block,1280)
        material=expand(kdk,b'RXC/DEK/v10'+struct.pack('<Q',len(block))+block,1280)
        mac_key=expand(kdk,b'RXC/AUTHKEY/v10'+struct.pack('<Q',len(block))+block,32)
        ciphertext=ctr_reference(plain,material,base[1360:2384])
        check(blob[2384:-32]==ciphertext,'all CTR bytes and partial final block match independent Feistel/CTR-FF8192 equations')
        check(len({ciphertext[i:i+1024] for i in (0,1024)})==2,'repeated plaintext blocks encrypt differently at different positions')
        tag=A('RXC/TAG/v10',base+target+ciphertext,secret=mac_key)
        check(tag==blob[-32:],'Argon2id MAC authenticates the full header, IV, target and ciphertext')
        check(all(secret not in blob for secret in (key,root,y,material,target)),'derived secret state is not serialized')
        sequence=subprocess.check_output([driver,'reserve',str(work/'state.ivlog'),token.hex()],text=True,timeout=10).strip()
        check(sequence=='1','new process resumes the same persistent IV journal after encryption')
        check(not list(work.glob('*.tmp.*')),'no staging files remain')
        if args.examples:
            ex=Path(args.examples);ex.mkdir(parents=True,exist_ok=True)
            for name,data in [('original.bin',plain),('exemplo.rxc',blob),('chave-teste.bin',key),('target-teste.bin',target),('iv-central-teste.bin',central),('usuario-teste.iv',token),('salt-teste.bin',salt)]:
                (ex/name).write_bytes(data);os.chmod(ex/name,0o600)
            (ex/'README.txt').write_text('DADOS PUBLICOS DE TESTE: nunca use estas credenciais para dados reais.\n./bin/randomx-cifra unlock --in examples/exemplo.rxc --out recuperado.bin --key examples/chave-teste.bin --target examples/target-teste.bin\ncmp examples/original.bin recuperado.bin\nO IV central foi fornecido explicitamente na criacao da ficha. As fichas/IVs nao sao chaves de autorizacao.\n')
        report={'format':'RXCIFR10','protocol_count':1,'tree_levels':3,'iv_bytes':1024,'salt_bytes':1280,'salt_concatenated_before_blake2b':True,'block_mode':'CTR-FF8192 big-endian; Argon2id MAC; not standard GCM','target_in_envelope':False,'state_bytes':1280,'target_bytes':1280,'wide_rounds':4,
                'binary_sha256':hashlib.sha256(Path(binary).read_bytes()).hexdigest(),'checks':checks,'timings':timings,'test_data_only':True,
                'vector':{'plain_hex':plain.hex(),'envelope_hex':blob.hex(),'test_key_hex':key.hex(),'test_target_hex':target.hex(),'central_iv_hex':central.hex(),'user_assignment_hex':token.hex(),'raw_randomx_test_output_hex':y.hex(),'material_sha256':hashlib.sha256(material).hexdigest()}}
        if args.report:Path(args.report).write_text(json.dumps(report,indent=2)+'\n')
    print(f'PASS: {len(checks)} acceptance checks',flush=True)
if __name__=='__main__':main()
