# Proposta #40: proteção de saídas em claro, diário e logs

Base: branch `review39-signed-seeds`, commit
`2e062d741ab7cafa2cb928de1f4aef37774b7f9f62f4fe364e64d815f1e396f1`.

O CLI exige **ramfs** para chaves emitidas pelo programa, sais, IVs,
target secreto e texto recuperado por `unlock`. O diretório não pode
ter escrita compartilhada; o programa usa o descritor do diretório já
verificado para criar, publicar e remover o seu arquivo temporário.
Também confere o tipo de filesystem do inode recém-aberto **antes** de
gravar dados. Um destino já existente não é substituído. Não há fallback
para disco, `/tmp` comum ou `tmpfs`.

O ciphertext, a chave pública, a política assinada e o diário monotônico
de IV podem permanecer em armazenamento persistente. O diário não é movido para RAM:
um reinício não deve permitir reutilizar os contadores. O patch também
não muda de lugar nem apaga os arquivos que o usuário já tinha em disco.
O lock auxiliar da fila do pool guarda estado de sincronização, não buffers
da KDF.

Arquivos em ramfs não sobrevivem a uma reinicialização. Antes de usar a
nova política em produção, organize o armazenamento de chaves em um cofre
separado e um fluxo de recuperação: não deixe a única cópia de um segredo
em uma montagem volátil. Ramfs também não tem limite próprio de tamanho.

**Não é apagamento de SSD:** não implementa sobrescrita direta de blocos nem
comandos automáticos ao controlador NVMe. Protege a criação das novas
saídas no caminho auditado; não prova ausência de resíduos de versões
anteriores, de hibernação, de snapshots de VM ou de dumps do host.

Validação: a cifra compilou. `volatile-output-test` passou 22 verificações,
incluindo recusa do filesystem real de teste, tmpfs simulado, inode não
volátil, diretório substituído, concorrência no nome e rollback.
Não foi montado um ramfs real neste ambiente nem testada mídia física.

## Limpeza lógica de temporários comuns

Para um temporário que a cifra criou em um sistema de arquivos comum,
o caminho de descarte **antes da publicação** mantém o descritor
original e confere o inode, o dono, o tamanho e a ausência de outros
links. Tenta uma passagem pseudoaleatória e uma de zeros, com
sincronização em cada passagem concluída, antes de remover seu nome.
Se a primeira passagem falhar, ainda tenta zerar o temporário quando
isso continuar seguro. Uma falha é avisada sem expor o caminho.

Não sobrescreve entradas, arquivos de terceiros, arquivos já
publicados, históricos, snapshots ou o dispositivo. Em SSDs, a
sobrescrita lógica não prova que as células físicas anteriores foram
atingidas. A rotina também não roda se o processo for morto sem chance
de executar sua limpeza. A sanitização do controlador NVMe permanece
separada e não foi adicionada à cifra.

## Diário de IVs e logs

O formato persistente `RXIVLG12` grava apenas SHA-256 da ficha
serializada completa `RXIV0015` (32 bytes) e o contador da reserva
(4 bytes, little-endian). O IV-base, a data e os IDs não são mais gravados
em claro no diário novo. O mecanismo de alocação, o IV efetivo e o formato
do arquivo cifrado não mudam.

Migração de `RXIVLG11` para `RXIVLG12`:

1. Pare **todos** os processos que reservam IVs dessa ficha, inclusive os
   da versão antiga. Mantenha-os parados até concluir a troca.
2. Execute `randomx-cifra iv-journal-migrate --in legado.ivlog --out novo.ivlog`.
   O destino precisa ser novo. Cada reserva é validada e convertida, sem
   modificar o original. Um diário truncado ou com sequência inválida é
   recusado.
3. Configure os processos para usar **somente** o novo caminho em
   `--iv-state`. Não use o legado para cifrar, nem volte a uma versão antiga
   com essas fichas. Não troque por um diário vazio, nem restaure um
   snapshot antigo mantendo fichas já usadas. Isso pode reutilizar IVs.

O legado e seus backups ainda contêm IVs em claro. A migração não os
apaga, nem altera cópias ou snapshots. Não aponte duas instalações ou
duas réplicas para diários independentes que atendam à mesma ficha.

O CLI não repete argumentos inválidos nem imprime data, IDs ou contador
de IV nas mensagens padrão de progresso. Isso não protege segredos
colocados na linha de comando contra o histórico do shell ou a lista de
processos. `info` continua sendo uma consulta explícita a metadados do
envelope. O transporte recusa HTTPS se `SSLKEYLOGFILE` estiver definida
(mesmo vazia), antes de inicializar o libcurl.
