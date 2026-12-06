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

# Validação atual — checkpoints DMA do Argon2, entrega de08/11/2026 por exceção autorizada

Make e CMake estático/compartilhado: configuração/compilação concluídas. Os executáveis CMake passaram --version. O executável Make está em bin/randomx-cifra; fontes completas, bibliotecas, headers e instalador acompanham. As compilações e regressões datam de05/11 e foram preservadas; o teste específico e o fechamento da entrega ocorreram em08/11 por autorização excepcional do usuário.

Fixture específica: 141 verificações aprovadas; 11 cenários. Threads reais, segmentos e observação DMA sintéticos; MEMLOCK e outras dependências indicadas nos wrappers da fixture são simuladas apenas nesse executável de teste. Exercita consultas no coordenador, sucesso, recusas em fronteiras de slices e limpeza da matriz depois dos joins. Não executa um KDF real com custos reduzidos nem certifica hardware. A primeira execução passou; a revisão encontrou uma possibilidade de data race na detecção de um poll indevido de worker dentro da fixture. Após corrigir apenas o teste, suas141 verificações foram repetidas e passaram; não se contam como282 verificações distintas.

Regressões executadas uma vez nesta etapa: 113 verificações de segurança/criptografia, 6 casos de recusa do monitor na admissão, 6 casos de preflight e 18 verificações de preservação de errno/cleanup de flock. Todos passaram. O parser do monitor, a portabilidade de syscalls e os testes de clocks/NNP não foram repetidos: seus módulos não mudaram.

Revisão independente estática: nenhum defeito concreto encontrado no delta. A ordem join -> wipe da matriz também foi examinada. As consultas pre/post da expansão final de derive e o wipe de out foram compilados e revisados, mas esse ramo não foi executado em KDF completo nesta etapa.

Pendentes: interrupção dentro de segmentos dos workers, inicialização anterior e processamento posterior do cache, publicação final da CLI, validação física de DMA/hotplug/TPM e KDF completo com custos de produção. A sondagem real do monitor já havia falhado em setup na janela das07h; não foi repetida sem mudança de condição.

Instalação validada em prefixo isolado com executável/headers idênticos aos desta entrega. Dez helpers de syscall permanecem locais/ocultos, sem wrappers de teste no executável de produção. Pacote/checkpoint locais; Library indisponível. Fila e candidata cumulativa15.2.0 permanecem não reconciliadas.

Evidências: reports/review38-slices-20261105/. Relatórios anteriores preservados, sem contá-los como testes novos.
