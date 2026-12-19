# Revisão isolada das propostas #34 e #38

Este artefato reúne alterações para avaliação das políticas de páginas de memória
e das precondições observáveis de DMA. A base fornecida é
`RandomX-Cifra-15.1.0-candidate-proposal04.tar.gz`, com SHA-256
`dc6e5d1bf244109d10c3c99626368fc6efd2f679a0141db0fa016eaa1420ea5c`.

O pacote original foi preservado. Esta revisão não substitui a v15.2 histórica
mencionada pelo usuário: esse estado cumulativo e seu checkpoint global ainda
não foram recuperados para comparação. A incorporação a uma versão cumulativa
exige reconciliar as alterações aqui presentes com aquela base. A análise
também não declara concluída a fila de propostas.

## #34 — política de páginas

`source/src/secure_memory.c` exige páginas nativas de 4096 bytes. A inicialização
mantém a desativação dos core dumps e, antes de `mlockall(MCL_CURRENT |
MCL_FUTURE)`, chama `PR_SET_THP_DISABLE` com valor 1 e confirma
`PR_GET_THP_DISABLE == 1`. A ordem é necessária porque o bloqueio de páginas
atuais ou futuras pode provocar faltas de página antes de um `madvise` posterior.
Falha em estabelecer essa política impede a inicialização; não há alternativa
que prossiga sem proteção.

A leitura de `/sys/kernel/mm/transparent_hugepage/enabled` produz somente um
estado diagnóstico fixo, acessível por `rx_security_thp_policy()`:
`always`, `madvise`, `never`, `unavailable` ou `unrecognized`; antes da inspeção,
o estado é `not-inspected`. O conteúdo arbitrário do arquivo não é exportado.
Esse diagnóstico não altera a política global do kernel e não dispensa os
controles obrigatórios do processo e dos mapeamentos.

`rx_secure_protect` valida ponteiros e limites aritméticos, cobre todas as
páginas do intervalo solicitado e exige sucesso de `MADV_NOHUGEPAGE`,
`MADV_DONTDUMP` e `mlock`. A função não escreve no intervalo: entradas da KDF
podem incluir salt literal ou mapeamentos somente leitura.

`rx_secure_alloc` cria um mapeamento anônimo privado, arredonda o payload para
múltiplos de 4096 bytes e reserva uma página adicional para os metadados. Após
aplicar as proteções, realiza uma leitura e uma escrita `volatile` do mesmo byte
em cada página nova. Essa passagem provoca o acesso às páginas sem substituir
zeros por um marcador. Os bytes do payload continuam zerados; o cabeçalho do
alocador é preenchido depois. A liberação preserva a limpeza com CSPRNG seguida
de zeros antes de `munmap`.

A política não demonstra que hugepages existentes antes da inicialização foram
divididas. Tampouco demonstra latência uniforme, residência permanente de todas
as traduções no TLB ou ausência de canais laterais. O TLB tem capacidade finita;
prefault e paginação de 4 KiB não constituem uma prova de tempo constante.

## #38 — precondições observáveis de DMA

`source/src/platform_dma.cpp` inspeciona caminhos fixos do sysfs, com leitura
limitada, validação de nomes e tratamento de erros. A admissão exige um inventário
IOMMU legível e válido, pelo menos um grupo contendo dispositivos e, para cada
grupo populado, um atributo `type` legível com valor exatamente `DMA`, `DMA-FQ`
ou `blocked`. Um diretório de grupo vazio não prova proteção; `identity`, tipos
desconhecidos e ausência do atributo em grupos populados são recusados. A
enumeração de dispositivos também deve ser legível nos grupos vazios.

Para Thunderbolt, cada domínio observado deve ter nome válido e atributo
`security` legível igual a `user` ou `secure`. Outros modos são recusados.
Um inventário com outras entradas de dispositivos e nenhum domínio impede a
admissão; o código não comprova a vinculação individual de cada dispositivo a
um domínio. Uma árvore de dispositivos vazia é aceitável. A ausência do caminho
Thunderbolt só é aceita quando uma enumeração legível de `/sys/bus` também
confirma a ausência desse barramento; erro de acesso não equivale a ausência.

`rx_dma_preflight()` constrói uma observação nova em cada chamada. A política
é aplicada nestes pontos:

- `Operation::Operation`, antes de entrar na fila e novamente depois da espera,
  imediatamente antes de alocar o pool. Uma operação aninhada reutiliza o
  contexto já ativo.
- `randomx_init_cache`, antes de copiar o material de chave e antes de decidir
  reutilizar ou reinicializar um cache.
- `initCache`, antes da inicialização interna da matriz Argon2id do cache.

Essas verificações não significam que toda alocação de cache antecedente à
chamada de inicialização seja impedida. O ponto protegido é a admissão do pool
e o processamento do material de chave/matriz nas entradas indicadas.

Os valores do sysfs representam leituras sequenciais, sem garantia de uma
fotografia atômica da plataforma. A implementação não
configura a IOMMU, não modifica firmware, não autoriza dispositivos e não prova
que as páginas deste processo estão excluídas de todos os domínios DMA. Também
não bloqueia hotplug, reconfiguração concorrente ou mudanças após a observação.
Isolamento físico, persistência e a configuração do host continuam dependentes
de implantação e validação específicas. Um kernel antigo sem metadados
suficientes pode ser recusado mesmo que possua alguma proteção de hardware.

## Compatibilidade e validação

As alterações acrescentam condições de admissão e proteção de memória. Elas
preservam o protocolo e os custos da base fornecida: RXCIFR15, KDF principal de
1 GiB com quatro passes, cache RandomX de 256 MiB com quatro passes, perfil de
paralelismo autenticado e backend TPM2 de geração do salt. Não há redução de
custos nem substituição do contador por relógio ou serviço HTTP. Novas recusas
em plataformas que não atendem às políticas são comportamento esperado.

A evidência registrada aqui limita-se aos **20 cenários isolados de política
de páginas** e aos **47 casos de precondições DMA** que passaram. Os cenários
de páginas cobrem ordem das chamadas, falhas, limites, entradas somente leitura,
prefault preservando zeros e diagnóstico sysfs. Os casos DMA exercitam a
avaliação e a inspeção por meio de entradas controladas. Ambos distinguem
simulações de syscalls/sysfs de validação física. Contagens por byte dentro dos
testes não representam milhares de testes independentes.

O relatório final da execução registrará separadamente compilação, demais
testes executados, observações do kernel real e bloqueios encontrados. A
existência de um teste de `smaps` ou de um teste de integração no código não
representa, por si só, aprovação dele. Este documento não afirma roundtrip
integral, validação de TPM físico ou isolamento DMA efetivo.

As fórmulas e o predicado de admissão correspondentes constam de
`equacoes-cifra-review-34-38.md`.
