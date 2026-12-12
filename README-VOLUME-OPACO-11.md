# Proposta #11: volume opaco para dois arquivos já cifrados

O volume é uma camada nova por cima de dois arquivos RXCIFR15 já
cifrados. Os comandos `seal` e `unlock` não mudam, e nenhuma chave ou
arquivo existente é removido.

```sh
randomx-cifra opaque-pack --first A.rxc --first-key cred-A \
  --second B.rxc --second-key cred-B --slot-capacity BYTES --out volume
randomx-cifra opaque-unpack --in volume --key cred-A --out /caminho-ramfs/A.rxc
```

Substitua BYTES pela mesma capacidade de arquivo para os dois slots.
São aceitas duas credenciais distintas de até 1.280 bytes, lidas de
arquivos, não como texto da linha de comando. Prefira credenciais
longas e aleatórias. O pepper já provisionado no host continua
necessário. O pacote não guarda esse pepper nem as credenciais.
Para obter o texto original, rode `unlock` com as credenciais do
arquivo RXCIFR15 extraído.

O volume não começa com magic de protocolo: os primeiros 32 bytes
formam um salt aleatório. O restante contém oito registros do mesmo
tamanho, inicialmente preenchidos por CSPRNG. Dois deles são
substituídos por arquivos autenticados com AES-GCM, cada um com
comprimento real dentro da área cifrada. A posição é derivada da
saída do Argon2id com pepper e salt, não de um hash rápido da senha.
Cada credencial tem duas posições candidatas distintas. Isso permite
tratar uma colisão sem sobrepor registros.

O empacotamento requer um caminho novo; a extração é restrita a ramfs
e não revela por mensagem qual slot autenticou. O caminho não executa
TRIM, BLKDISCARD nem elimina chaves por tentativas erradas. Um usuário
sem a credencial correta não pode apagar o segundo arquivo por meio do
comando. A política de recuperação e os originais são preservados.

Ausência de magic e preenchimento aleatório **não** são uma prova
contra coerção ou perícia. Tamanho, cópias anteriores, timestamps,
snapshots, histórico do shell, nomes de arquivos, sistema operacional
e observações durante o uso podem revelar informação. Não se promete
invisibilidade, ausência de rastros no host nem indetectabilidade
estatística a partir de um teste de qui-quadrado.

`make -f Makefile.cifra opaque-volume-test` usa GCM real e uma KDF
sintética na fixture para testar as duas credenciais, pepper, alteração
do salt, adulteração e truncamento. Para qualificar no host, execute
o ciclo com Argon2id completo e uma montagem ramfs real.
