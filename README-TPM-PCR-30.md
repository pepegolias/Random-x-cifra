# #30: Selamento local por TPM2 e medições de boot

`randomx-cifra-tpm` usa o dispositivo Linux `/dev/tpmrm0` e um
**objeto pai persistente da hierarquia Owner** provisionado pelo administrador.
Requer `tpm2-tools`, os binários `/usr/bin/tpm2_*`, Python/Linux,
`cryptography`, swap desativado e o binário principal `randomx-cifra` no mesmo diretório do auxiliar.
Não há troca automática de TPM, driver, senha ou banco PCR. Não altera
o formato RXCIFR15 nem o funcionamento do CLI principal.

Obtenha um perfil aprovado fora de um host suspeito. O arquivo deve
conter, em ordem, os oito valores binários SHA-256 de PCR 0–7 (256 bytes).
No ambiente de referência, depois da verificação independente do boot:

```sh
tpm2_pcrread -T device:/dev/tpmrm0 -o pcr-aprovado.bin sha256:0,1,2,3,4,5,6,7
```

Proteja o perfil contra alteração e escolha um handle persistente pai
administrado e documentado para esse TPM. O utilitário não instala nem
cria recursos persistentes, não lê a hierarquia de endosso e não
provisiona o contador NV usado no salt.

```sh
randomx-cifra-tpm provision --parent 0x81000042 --pcr-profile pcr-aprovado.bin \
  --kind key --input chave.bin --out chave.tpm
randomx-cifra-tpm seal --parent 0x81000042 --pcr-profile pcr-aprovado.bin \
  --bundle chave.tpm --in dados --out dados.rxc --target-out alvo \
  --iv-user ficha --iv-state diario
randomx-cifra-tpm unlock --parent 0x81000042 --pcr-profile pcr-aprovado.bin \
  --bundle chave.tpm --in dados.rxc --out recuperado --target alvo
```

A chave principal são os 1.280 bytes que o operador já escolheu.
`provision --kind salt` protege um salt de 1.280 bytes; use
`seal --salt-bundle salt.tpm` para fornecê-lo apenas após as verificações.
`provision --kind pepper` aceita 32 bytes e `security-init --bundle
pepper.tpm --authority-public autoridade --policy politica` passa o
pepper por pipe. Não apaga cópias originais nem força quem ainda as tem
a passar pelo TPM. Se o substrato de boot mudar, o esperado é recusa;
planeje recuperação offline antes de ativar. Não substitua medições
cegamente para eliminar erros de autorização.

## Modelo e formato

Seja (R = PCR_0 \\| \\cdots \\| PCR_7), na ordem do banco SHA-256, e
(P = \\mathrm{PolicyPCR}_{TPM2}(R, \\{0,\\ldots,7\\})). Um segredo
de transporte uniforme (K \\in \\{0,1\\}^{256}), independente da
chave principal, entra em objeto `keyedhash` fixo ao TPM e ao pai:
`fixedtpm|fixedparent`, sem `userwithauth`. O TPM apenas libera
(K) quando a sessão real satisfaz (P). A política usa o comando
nativo [TPM2 PolicyPCR](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_policypcr.1/)
e a [autorização PCR](https://tpm2-tools.readthedocs.io/en/stable/man/common/authorizations/),
não uma comparação local que substitua a autorização do TPM.

O envelope é `A || AES-256-GCM(K,N,S,A)`, onde `A` é a concatenação
`"RXTPM030" || tipo:u8 || SHA256(R):32 || N:12 || |U|:u16 ||
|V|:u16 || |S|:u16 || U || V`, (U,V) são os blobs público/privado do
TPM, (S) é o segredo original e (N) é o nonce aleatório. Inteiros
multibyte são big-endian. A tag tem 16 bytes. Não se publica texto claro
intermediário: a operação nativa lê a chave e um salt opcional por
descritores Linux anônimos selados contra escrita, ou o pepper por pipe.

## Limites

É uma etapa **local** da #30. Não há atestação remota EK/AK, prova contra
SMM usando latência nem provisionamento de recuperação física; não
deduzir esses requisitos da política PCR. Só detecta mudança refletida
nos PCRs escolhidos. Não protege a leitura por root ou firmware hostil
depois da liberação, uma cópia da chave, ou bus TPM sondado; as
ferramentas TPM desta etapa não configuram criptografia dos parâmetros
de sessão. A checagem de swap é inicial e pressupõe administração confiável; não controla swap do hipervisor. O auxiliar Python não garante limpeza de buffers
intermediários. O binário nativo preserva suas proteções usuais. A
separação de hardware exige um TPM ou vTPM realmente confiável.

Os testes de fixture cobrem estrutura/AAD, perfil errado, adulteração,
recusa antes de solicitar unseal e entrega ao processo por memfd
somente leitura. Não substituem teste em TPM real, boot conhecido,
atualização de firmware nem recuperação.
