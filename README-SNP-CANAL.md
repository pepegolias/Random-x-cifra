# Canal da cifra completa na base AMD SEV-SNP

Esta é uma candidata **sobre a ponta reconciliada**, não uma adaptação que
substitui o gate de plataforma por Intel TDX. O caminho usa o mesmo
verificador de política assinada e VCEK da #25. No guest, `seal` e
`unlock` executam o binário reconciliado; não há fallback local no
cliente. A chave principal continua sendo a escolhida pelo operador.
Não inclui MPC.

A operação continua com a admissão original e sua autorização remota,
além da prova de canal. Não remove CET, política SMT, swap desativado,
keyring, VMGenID, relógios/seed autenticados, TPM, ou requisitos de DMA
da base reconciliada. **AMD SEV-SNP sozinho não fornece o provedor de
DMA R3**. O código reconciliado ainda exige `/dev/rxcifra-dma`. Não se
confirma esta implantação num provedor genérico de SNP, nem se
reclassifica o código reconciliado como a variante sem R3 por trocar o
transporte.

## Vínculo criptográfico

O cliente gera nonce imprevisível de 32 bytes. O guest abre o inode do
binário `randomx-cifra` presente na imagem medida, mede seu SHA-256
e o executa pelo mesmo descritor, em vez de reabrir um caminho que
possa mudar. Gera também um certificado efêmero C com chave privada
mantida no guest. O laudo SNP inclui
```text
REPORT_DATA = SHA-512("RandomX-Cifra/snp-tls/1\0" || nonce[32] ||
                      SHA-256(C_DER)[32] || SHA-256(binário)[32])
```
O cliente fixa o hash do binário, usa seus próprios arquivos ancorados
por administrador e verifica política, VCEK, assinatura, TCB e relógio
autenticado. Exige então a prova de posse da chave do certificado
por TLS 1.3. A conexão também exige um certificado de cliente aceito.
Só depois chegam chave, target, dados e, quando aplicável, o salt ou WAV.
O serviço derruba a operação se não puder obter a trava de logind,
usa ramfs privada sem swap e devolve o resultado no mesmo TLS.

O canal SNP não substitui o recibo remoto do CLI reconciliado. Um
laudo do transporte não autoriza a operação nativa por si só.
Uma imagem com configuração ou binário mutável fora do boot medido
não é uma implantação confiável: fixe a imagem e a raiz verificada,
sem chaves privadas do operador, em uma cadeia de medição que inclua
esse serviço. Firewall privado e clientes dedicados são necessários.

## Instalação de referência

1. No guest SNP qualificado, compile `make -f Makefile.cifra all snp-channel`.
   Instale o binário nativo como `/usr/local/bin/randomx-cifra`,
   `tools/randomx-cifra-snp` como `/usr/local/bin/randomx-cifra-snp`
   e `rxc-snp-channel` como `/usr/local/libexec/rxc-snp-channel`.
   O serviço usa Python 3.10+ e cryptography. Prepare a política
   nativa com o hash do binário final, segundo [README-SNP-25.md](README-SNP-25.md).
2. Do lado do cliente, instale o mesmo CLI e verificador e coloque
   os três arquivos de confiança `snp-authority.pub`, `snp-policy.bin`
   e `snp-vcek.der` em `/etc/randomx-cifra/snp-channel-client`.
   Chaves públicas, política e diretório precisam ser de root e não
   graváveis por grupo/terceiros. Configure as três âncoras Roughtime no
   cliente independentemente do host. O valor de `--core-sha256` vem
   do binário/política aprovados por canal confiável, não por descoberta.
3. Em guest medido, prepare a CA cliente e a conta não root, monte
   `/run/rxcifra-snp` como **ramfs** privado da conta (não tmpfs), e
   deixe swap desabilitado. Veja os exemplos em `deployment/snp-channel`.
   A opção `--admin-cert-sha256` fixa o certificado que pode enviar
   `init` ou `advance`. O transporte nativo do recibo deve estar
   disponível, conforme [README-SNP-25.md](README-SNP-25.md). Para
   `seal`, aponte para diário RXIVLG12 existente e persistente; migre com
   `iv-journal-migrate` seguindo o manual. Só crie um diário novo com
   atribuições inéditas. Não compartilhe ou restaure um diário antigo.
4. Habilite o serviço apenas em rede privada. Um eventual encaminhador
   TCP não pode terminar TLS. As políticas de Roughtime, atestação e
   proteção do guest continuam sob controle do operador.

```bash
opts=(--host "$HOST" --client-cert cliente.crt --client-key cliente.key \
      --core-sha256 "$SHA256_APROVADO")
randomx-cifra-snp seal "${opts[@]}" --in original --key chave.bin \
    --iv-user usuario.iv --out-dir cifrado
randomx-cifra-snp unlock "${opts[@]}" --in cifrado/sealed.rxc --key chave.bin \
    --target cifrado/sealed.target --out-dir recuperado
```

O `seal` também aceita `--cover-wav`, e `unlock` lê o envelope WAV v2
automaticamente. O formato nativo de novos arquivos continua RXCIFR17 na
linha reconciliada. O transporte WAV e o padding autenticado foram
portados; a validação da cifra de ponta a ponta e do hardware continua
pendente. A opção experimental #29 foi portada para o endereçamento lógico da
matriz reconciliada e o auxiliar TPM local da #30 preserva o selamento
PCR separado. O CLI nativo reconstrói cotas Shamir em memória; a criação de
cotas segue a política RAMFS das saídas sensíveis. KMS/ABE/S3 pode
ser executado como ferramenta separada dentro do guest confiável,
sem confundir seu modo AWS Nitro existente com este canal SNP.
O canal recebe a chave completa escolhida pelo operador, não cotas.
Interface gráfica e composição KMS/ABE/S3 dentro do protocolo do
canal não fazem parte desta porta. Não houve troca da main nesta etapa.
