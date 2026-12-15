# Controle de acesso adicional: KMS e cofre de tokens

O comando separado `randomx-cifra-access` só lê o contêiner que saiu de
`randomx-cifra seal` (RXCIFR15/16/17, ou WAV cifrado). Ele nunca pede a chave
principal e não modifica a cifra, seus critérios de admissão, as cotas, o
pepper, a R3 nem a #17. Escolha a chave principal como antes. Use Python
3.10+, com `tools/requirements-access.txt` em ambiente isolado; o pacote
distribui essa lista, mas não instala dependências da internet. O módulo
não foi executado nem validado em uma conta AWS.

## Envelope local

```sh
randomx-cifra-access wrap --in arquivo.rxc --out arquivo.rxa --kms-key "$KMS_ARN"
randomx-cifra-access unwrap --in arquivo.rxa --out recuperado.rxc --kms-key "$KMS_ARN"
```

Depois de `unwrap`, abra o contêiner recuperado com o `unlock` normal.
Um WAV embrulhado **não** é um WAV reproduzível. O limite desta ferramenta
fica em 128 MiB do contêiner interno. Não arquive a cópia interna ao
lado do envelope se a intenção é exigir KMS; nenhuma cópia é apagada
automaticamente. Não substitui arquivos existentes.

Use uma chave **simétrica** AWS KMS indicada pelo ARN (não alias), com
permissões distintas `kms:GenerateDataKey` e `kms:Decrypt`. A KEK do KMS
não é a chave da cifra. Se a organização exige HSM dedicado, use uma KEK
em armazenamento de chaves personalizado AWS CloudHSM, observadas as
restrições da AWS (não suponha compatibilidade desse armazenamento com
atestação Nitro); o chip custodia a KEK e não executa a cifra RXCIFR15.
Restrinja o IAM e a política da chave ao contexto
`kms:EncryptionContext:protocol = RandomX-Cifra/RXACCESS1`. É possível
exigir sessão autorizada via provedor de identidade e limitar políticas
por tags e validade de sessão. Isso é **controle online por atributos**,
não é, por si só, criptografia ABE. Não permita que o próprio usuário conceda a si
mesmo tags de autorização nem mantenha grants de decrypt alternativos.

## Cofre online

```sh
randomx-cifra-access deposit --in arquivo.rxc --out token.txt --kms-key "$KMS_ARN" \
    --bucket "$BUCKET" --account "$AWS_ACCOUNT" --region "$AWS_REGION"
randomx-cifra-access redeem --token-file token.txt --out recuperado.rxc --kms-key "$KMS_ARN" \
    --bucket "$BUCKET" --account "$AWS_ACCOUNT" --region "$AWS_REGION"
```

Use bucket S3 privado, Block Public Access, política que exige TLS e
auditoria de acesso a objetos. O cofre recebe apenas o envelope cifrado.
Limitam-se as funções de depósito/resgate a PutObject/GetObject no
prefixo `rxaccess/v1/`; não dê ListBucket a leitores desnecessariamente.
Quem tem o token ainda precisa de GetObject e da liberação KMS. Trate o
token como identificador sensível: ele aparece no caminho do objeto e
pode aparecer nos registros autorizados do S3. Se o depósito não for
confirmado, guarde o identificador e confirme o resgate ou a auditoria
antes de apagar a cópia de entrada. Não há retirada automática de
cópias previamente exportadas ou já decifradas.

## Liberação atestada: integração KMS Recipient

Acrescente `--nitro` ao comando executado no enclave. A imagem medida
precisa incluir a [biblioteca NSM da AWS](https://github.com/aws/aws-nitro-enclaves-nsm-api)
em `/usr/lib/libnsm.so`, OpenSSL em `/usr/bin/openssl` e comunicação
HTTPS autenticada com KMS (na instância Nitro, normalmente por proxy
vsock que não termina o TLS). O CLI gera RSA-2048 de sessão dentro do
enclave, vincula a chave pública ao documento assinado pelo NSM e passa
a chave privada ao OpenSSL por descritor anônimo, não por arquivo
persistente. A política da KEK deve exigir uma medição aprovada com
`kms:RecipientAttestation:ImageSha384` (ou PCRs específicos) tanto para
GenerateDataKey quanto para Decrypt, sem autorização alternativa que
permita omitir atestação. O caminho Nitro não aceita DEK aberta nem
continua sem NSM.

Este código **não** produz ou implanta a imagem Nitro, não fornece o
canal autenticado para receber a chave principal do operador e não
atesta o `unlock` RXCIFR15. Para isolamento integral, o binário da
cifra, a chave principal, os intermediários e as saídas sensíveis
precisam ficar no enclave ou usar canal cifrado até o destinatário.
R3, TPM, logind, memória e transporte para AWS continuam exigindo uma
implantação compatível; jamais use essas flags no host para emular o
isolamento. O Python não promete zeragem de memória da DEK nem proteção
contra leitura da RAM em execução fora do enclave.

## Camada CP-ABE (opcional, ainda não validada)

Use os binários da [OpenABE](https://github.com/zeutro/openabe/tree/master/cli)
fornecidos pelo seu administrador em `/usr/local/bin/oabe_enc` e
`/usr/local/bin/oabe_dec`. Não são distribuídos no pacote. Uma autoridade
separada inicializa o domínio CP com `oabe_setup -s CP`, guarda a chave
mestra da autoridade (MSK) e emite chaves de atributos via `oabe_keygen`;
essas chaves não são a chave principal da cifra.

Acrescente a `wrap` ou `deposit` as opções
`--abe-public mpk.cpabe --abe-policy 'Manager and Finance'`.
Em `unwrap` ou `redeem`, passe
`--abe-public mpk.cpabe --abe-private pessoa.key`. Use parâmetros públicos
validados por um canal confiável e proteja as chaves de atributos. A
implementação utiliza o CP-ABE da biblioteca para proteger um fator
independente de 32 bytes; o fator abre somente o envelope KMS e ainda
é preciso obter a autorização KMS. O formato ABE externo é
`A' || AES-256-GCM(fator, nonce', RXACCESS1-completo, A')`, com
`A' = "RXABEG1" || nonce'[12] || len(fator encapsulado)[uint32 BE] || fator encapsulado`.

A biblioteca roda separada e usa intermediários num diretório privado de
`/dev/shm`. O ambiente precisa proteger essa RAM (incluindo swap) e o
processo do OpenABE. Não faça downgrade para KMS simples se falhar a ABE.
Para expiração e revogação de usuários, mantenha a política online KMS
sem acesso perpétuo. Um atributo de época é possível para arquivos
novos ou reencapsulados usando novas políticas e chaves; chaves antigas
não vencem matematicamente para buffers offline da época antiga, e
não há aqui um serviço automático de reemissão ou migração.

## Formato matemático RXACCESS1

O KMS gera DEK uniforme de 32 bytes, independente da chave principal;
`E = KMS.Wrap(KEK, DEK; contexto)`. O contexto é o par
`protocol=RandomX-Cifra/RXACCESS1`, `object=id.hex()`, com id aleatório
de 32 bytes. O cabeçalho autenticado é a concatenação
`A = "RXACCESS1" || id[32] || nonce[12] || len(E)[uint16 BE] || E`.
O arquivo é `A || AES-256-GCM(DEK, nonce, contêiner, A)`, com tag de
16 bytes. Para cofre, o token é `rxt1_` seguido de id em hexadecimal;
o resgate verifica se o id do envelope combina com o token antes de
chamar o KMS, que por sua vez exige o contexto original. O destinatário
só publica o contêiner após autenticação GCM.

O serviço pode bloquear **novos** pedidos após revogar permissões.
Isso não invalida uma DEK já capturada, não apaga o texto claro já
obtido e não obriga o uso do KMS por quem mantém a cópia interna.

## Fora desta implementação

- MPC para RXCIFR15 sem montar a chave em nenhuma máquina. O Shamir
  original reconstrói no CLI, e o envelope KMS não muda essa propriedade.
- Execução integral e atestada do núcleo, incluindo a entrega protegida
  da chave escolhida pelo operador e as garantias da R3.

Para executar também o núcleo `seal`/`unlock` dentro de uma VM
confidencial atestada, consulte [README-TDX.md](README-TDX.md).
