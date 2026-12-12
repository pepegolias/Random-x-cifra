# Proposta #14: formato RXCIFR16 e transporte da chave

Novas cifragens saem em RXCIFR16. A leitura de RXCIFR15 mantém o caminho e a
autenticação de origem; nenhum arquivo existente é convertido ou alterado.
O cabeçalho mantém os 2560 bytes, mas o magic e a versão mudam juntos.
Um arquivo v16 termina com uma tag externa completa de 32 bytes, sem a
tag GCM do v15. O comando info mostra qual perfil encontrou.

As chamadas de Argon2id que derivam a cifra v16 usam saída bruta de
64 bytes e salts de 64 bytes derivados com domínios distintos do salt
completo de 1280 bytes. Os 640/1280 bytes internos expandidos não mudam
o tamanho do estado e não são entropia adicional. Continuam 1 GiB,
quatro passes e o perfil de núcleos assinado. A inicialização do cache
RandomX continua sendo construção de cache, não saída de hash Argon2id.
Os comandos legados de ficha de IV e os formatos anteriores não mudam.

A cifra interna existente é envolvida por ChaCha20 com chave de 256 bits
e HMAC-SHA512/256 com chave separada de 256 bits. O MAC usa comprimentos
fixos de oito bytes LE, em ordem: cabeçalho completo, target e ciphertext.
O vetor de 16 bytes de ChaCha20 no OpenSSL é quatro bytes zero seguidos
dos 12 primeiros bytes do challenge autenticado. A chave externa é
derivada no contexto do cabeçalho por arquivo, não compartilhada entre
arquivos. A tag é conferida em tempo constante antes de qualquer
decifragem. O salt continua dependendo do CSPRNG local e das verificações
de hardware já existentes. A expansão de saída, a tag e o ML-KEM não
demonstram 256 bits quânticos de segurança do protocolo completo.

## Transporte da chave completa (OpenSSL 3.5+)

- pq-keygen: cria um seed privado de 64 bytes em ramfs e a chave pública
  ML-KEM-1024 de 1568 bytes em saída separada.
- pq-key-wrap: recebe a chave completa do arquivo (1280 bytes), a chave
  pública validada do destinatário e um fator independente, aleatório,
  previamente combinado de 32 bytes. Produz RXKEM001, sem apagar entradas.
- pq-key-unwrap: exige o seed privado e exatamente o mesmo fator; valida
  todo o pacote antes de publicar a chave completa em ramfs.

RXKEM001 inclui 32 bytes aleatórios de salt, 32 de challenge, 1568 de
cápsula ML-KEM, 1280 de ciphertext e 32 de HMAC após o magic de 8 bytes.
Usa Argon2id de 1 GiB, quatro passes e quatro lanes fixas no transporte,
com saída bruta de 64 bytes. O combinador HMAC/HKDF incorpora a cápsula,
o segredo compartilhado e todo o cabeçalho, separando as duas chaves de
32 bytes. O pacote não autentica a identidade do remetente. Confira a
chave pública por canal confiável e guarde o seed e o fator separadamente.
Sem os fatores não existe recuperação alternativa.

Validação: vetores independentes de ChaCha20/HMAC, ML-KEM real e testes
de versão, salt, autenticação e adulteração; Argon2id e DMA simulados no
teste focado. Falta executar seal/unlock e transporte com Argon2id completo,
TPM, ramfs e equipamento qualificado.

Referências: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) e
[API ML-KEM do OpenSSL 3.5](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/).
