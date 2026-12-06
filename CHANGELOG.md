## Continuidade #38 — 26/11/2026

Revalidação de política em cada verificação, caminhos PCI aninhados e serialização da admissão secreta com fork/cancelamento. Proposta inteira pendente. Consulte `CONTINUIDADE-PROPOSTA38-20261126.md` e os relatórios atuais.

Estado atual: consulte CONTINUIDADE-PROPOSTA38-EXCECAO-20261119.md. As entradas anteriores abaixo permanecem como histórico.

Estado atual: proposta38 inteira em andamento. Consulte CONTINUIDADE-PROPOSTA38-20261119.md e os recibos atuais; entradas abaixo são históricas.

Current local extension: review38-authority-publication-r2-20261116. See RECOVERY-AUTHORITY-PUBLICATION-20261116.md. Earlier entries are historical evidence.

Current local extension: review38-publication-cleanup-r2-20261116. See RECOVERY-PUBLICATION-CLEANUP-20261116.md. Earlier entries preserve historical evidence.

Current local extension: review38-cli-publication-r2-20261115. See RECOVERY-DMA-CLI-PUBLICATION-20261115.md. Earlier entries preserve historical evidence.

Current local extension: review38-cache-jit-r2-20261111. See RECOVERY-DMA-CACHE-JIT-20261111.md and reports/review38-cache-jit-20261111. Earlier entries preserve historical evidence.

Current local extension: review38-cache-api-r2-20261111. See RECOVERY-DMA-CACHE-API-20261111.md and reports/review38-cache-api-20261111. Earlier entries preserve historical evidence.

Current local extension: review38-dataset-api-r2-20261110, closed 11 November 01h. See RECOVERY-DMA-DATASET-API-20261111.md and reports/review38-dataset-api-20261110. Earlier entries preserve historical evidence.

Current local extension: review38-dataset-guards-r2-20261110. See RECOVERY-DMA-DATASET-20261110.md and reports/review38-dataset-20261110. Earlier entries below preserve historical evidence.

Current local extension: review38-cache-guards-r2-20261110. See RECOVERY-DMA-CACHE-20261110.md and reports/review38-cache-20261110 for this window; earlier entries below are preserved historical evidence.

## 2026-11-08 — entrega da extensão parcial #38.R4 iniciada em05/11 às15h

- Consulta do observador pelo coordenador antes/depois dos slices Argon2; monitor local durante fill_parallel sem Operation.
- Todas as threads iniciadas são reunidas antes de propagar erros e apagar a matriz, inclusive falhas de criação parcial ou erros de worker.
- Consultas antes/depois de expandir a saída de derive; saída apagada se a consulta posterior falhar.
- Geometria usa aritmética sem overflow para o intervalo de limpeza. Custos criptográficos, CPU pinning, memória protegida, NNP, relógios e TPM2 preservados.
- Sem promessa de detecção instantânea, cobertura da CLI ou certificação física.

## 2026-11-05 — monitor DMA, recuperação parcial #38.R4

- Reconstrução do observador netlink autenticado, parser limitado e estado de falha permanente; bytes do monitor histórico de 23/10 continuam indisponíveis.
- Consulta na admissão e no empréstimo do pool; cleanup após falha posterior à alocação. Integração completa no cálculo e na saída continua pendente.
- Revisão independente detectou e corrigiu sobrescrita de errno de flock pelo monitor; regressão específica acompanha a entrega.
- Custos criptográficos, proteções de memória e TPM2 preservados. Layout C++ de Operation atualizado; consumidores devem ser recompilados.

# 04/11/2026, 18h — recuperação parcial #39.R3

Restaura pares COARSE/RAW antes do CSPRNG e após o contador TPM2, com codificação fixa, validação estrita e domínio de separação. Adapta o chamador para rx_direct_clock_gettime, preservando #41.R1/NNP. Testes focados e regressão aprovados; KAT legado atualizado por hashlib independente. Escopo e limites em RECOVERY-CLOCKS-20261104.md.

# 04/11/2026, 15h — recuperação #41.R3

Reconstrói NNP antes das credenciais e em cada thread chamadora da política de memória, com validação SET/GET estrita e diagnóstico TLS. Testes de falha, depois de pthread_once e isolamento entre threads; backend TPM2, custos e equações preservados. Detalhes em RECOVERY-NNP-20261104.md.

# 04/11/2026 — fechamento da integração iniciada em 03/11

Integra a camada de syscalls de #41.R1 nos chamadores reais de memória e salt da R2; adapta Make/CMake e fixtures; preserva backend TPM2, custos e condições de proteção. Entrega isolada com reconciliação cumulativa pendente. Evidências e limites em `REVIEW-41-INTEGRATION.md`.

# 15.1.0 candidate-proposal04

Integra contador TPM2 NV a geracao do salt; valida identidade e incremento.
Exige provisionamento previo; validacao fisica pendente. 256 verificacoes
direcionadas aprovadas. Custos e layout RXCIFR15 preservados.

# 15.0.0 candidate-proposal06

Paralelismo por topologia autenticado no perfil, KDF e cache; preenchimento concorrente preserva barreiras e protecoes. wide_state atualizado para t4.

# 14.0.0 parcial06

Quatro passes e pré-digestão BLAKE2b-512; formatos e políticas versionados. Paralelismo por topologia pendente.

# 13.1.0 — proposta #05

Argon2id/AVX2 obrigatório, afinidade por núcleo físico permitido e flush na transição da fase independente. 144 verificações na versão final.

# 13.0.0 candidate parcial04

Salt protegido com AES-256-KW, KEK derivada do pepper; header e domínios versionados; 100 verificações passaram nesta rodada. Contador hardware pendente.

# 12.1.0 candidate parcial — proposta #04

Geração híbrida com CSPRNG local não bloqueante, domínio e contexto; 1280 bytes preservados. Proteção do salt e contador de hardware pendentes.

# 12.0.0-candidate — Proposta Semanal #03 (2026-10-17)

- Camada AES-256-GCM externa com cabeçalho canônico como AAD.
- Chave AEAD independente via HKDF, tag de 16 bytes e schema 12/suite 2.
- Preservados Argon2id nativo K/X, pisos, época assinada, pré-MAC, cifra própria, MAC e proteções de memória.
- Novos testes de vetores AES-GCM, adulteração do AAD/ciphertext/tag/nonce e saída intacta em falha.
- V11 e seus arquivos não são convertidos ou substituídos.

# 11.0.0 — pepper, preflight e política / RXCIFR11

- Pepper obrigatório via pipe/socket e keyring Linux por UID, sem fallback.
- Cabeçalho completo em AD nativo e pepper em secret nativo do Argon2id,
  inclusive cache RandomX; perfil fixo 1 GiB/t=3/p=4 e pisos compilados.
- Política Ed25519 e piso de época externo, PoW de 16 bits e HMAC de cabeçalho
  antes da matriz; comparações em assembly sem saída antecipada; erro genérico.
- Pool de 1 GiB, orçamento de 2 GiB, teto de 70%, fila/jitter e lock por UID.
- Equações v0.12, cabeçalho de 2552 bytes, RXIV0011/RXIVLG11; migração exigida.
- 64 verificações de segurança/primitivas, quatro de pool e seis de entrada
  de pepper passaram com stubs
  descritos em VALIDACAO.md. Roundtrip integral bloqueado pelo MEMLOCK local.
- Keyring não equivale a HSM; anti-rollback persistente exige estado externo.

# 10.1.0 - Entradas escolhidas pelo usuario e csprng.xyz / RXCIFR10

- `keygen` exige `--in`: preserva 1..1280 bytes e concatena somente o complemento aleatorio necessario via API; grava a chave completa, sem padding.
- `ivgen`: raiz diaria de 1024 bytes da API; `saltgen` e salt automatico de `seal`: 1280 bytes da API.
- Parametro corrigido para `length`; JSON/Status/Base64/tamanho exato validados. HTTPS obrigatorio, sem redirects/fallback, timeout e limite de resposta.
- Conteudo escolhido nunca enviado; erros nao publicam saidas. `unlock` continua offline.
- Alocadores protegidos de libcurl/OpenSSL; RNG local preservado para Key-Split, desafio e limpeza. Nenhuma alteracao nas equacoes centrais ou no formato RXCIFR10.
- Binario Linux x86-64 dinamico, compilado no Ubuntu 24.04, requer libcurl/OpenSSL e certificados CA. Fontes e instalador incluidos.
- 37 verificacoes direcionadas e 3 verificacoes da ordem corrigida de carregamento TLS passaram; API real e recuperacao completa nao validadas neste ambiente (rede/MEMLOCK).

# 10.0.0 - KDK/HKDF, fragmentos e memoria obrigatoria / RXCIFR10

- KDK efemera Argon2id; HKDF-Expand com HMAC-BLAKE2b-512 separa DEK e K_MAC.
- KDK apagada antes da cifra de dados; DEK nunca alimenta Argon2id.
- Chaves e mascaras ativas em fragmentos XOR; consumo em assembly sem pilha.
- Core dumps desativados na entrada; pinning, DONTDUMP e CSPRNG→zeros obrigatorios.
- Buffers grandes em heap protegido; flags stack-protector-strong/cf-protection.
- Novos dominios /v10, ficha RXIV0010 e diario RXIVLG10; exige migracao da v9.
- 34 verificacoes novas e 59 vetores das primitivas alteradas passaram.
  Recuperacao completa RXCIFR10 nao foi executada pelo limite MEMLOCK de 8 MiB.
- Especificação de equações v0.11 completada: serialização H0, KDK, HMAC-
  BLAKE2b-512/HKDF-Expand, DEK/K_MAC, schedule, IV, CTR e fragmentos XOR.

# 9.1.0 - etapa anterior de protecao de memoria / RXCIFR09

- Linux: mlockall/MLock, MADV_DONTDUMP, PR_SET_DUMPABLE=0 e limite de core zero.
- Buffers dedicados, capacidade de vetores e pilhas das threads protegidos.
- Toda limpeza usa CSPRNG getrandom, seguido de explicit_bzero e barreira de compilador.
- Falha no CSPRNG ainda aplica zeros e termina com codigo 74; nao ha opcao de desligamento.
- Cache, scratchpad, estados BLAKE2b/Argon2id, codigo JIT, chaves e IVs incluidos.
- Mesmas equacoes, dominios e formato RXCIFR09. Bibliotecas C++ exigem recompilacao.
- Limite de memoria bloqueavel precisa comportar o trabalho real; recomendado 2 GiB.
- Validacao completa com 1 GiB bloqueada pelo limite de 8 MiB do ambiente de compilacao.

# 9.0.0 — cifra v0.10 / RXCIFR09

- Bloco, IV central, IVs derivados e contador interno: 1024 bytes.
- Concatenação delimitada de K e s em lugar do XOR inicial.
- Inicialização BLAKE2b/H' em lugar de W_A pesado da raiz.
- XOR entre os blocos iniciais; mistura e retorno XOR da RFC 9106 mantidos.
- Feistel de 320 rodadas com metades de 512 bytes e F baseada em G/BlaMka.
- Schedule preservado: 320 round keys de 16 bytes, com máscaras expandidas de 1024 bytes.
- Gerador por contador: XOR -> P da RFC -> Feistel -> XOR do mesmo R.
- Cabeçalho de 2384 bytes, ficha de 1044 bytes e registros de diário de 1048 bytes.
- Chave, salt, target e material M continuam com 1280 bytes; execução inteiramente local.
- Incompatível com contêineres, fichas e diários anteriores.
