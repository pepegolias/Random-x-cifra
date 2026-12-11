# Contrato de exclusão DMA da proposta #38.R3

Estado do candidato: os vetos do Linux 6.12 interceptam novos mapas em
caminhos identificados do IOMMU, da API de DMA e do SWIOTLB. Há uma ABI de
reserva e o aplicativo a exige para as duas matrizes. O backend genérico
nega empréstimos. Existe um backend Intel de adoção de PMR alto, ainda
sem uma placa e firmware qualificados para atestar a garantia global.
Validação em hardware permanece registrada separadamente.

## Admissão de novas solicitações de DMA

Seja R a reserva ativa. Para um pedido de N bytes com N > 0 e endereço
físico inicial A, o veto ocorre quando o último byte é irrepresentável ou
[A, A + N) intersecta R. As somas nesta notação são inteiras matemáticas.
Em um pedido por página, A = B + O, onde B é o endereço físico da página e
O é o deslocamento em bytes. Se B + O é irrepresentável, o pedido também é
recusado. O veto por intervalo fica inativo sem reserva ou quando N = 0.

No caminho comum de scatter/gather, o código aplica o predicado a cada
segmento CPU da lista antes de encaminhar o primeiro. Na API por recurso,
A é o endereço físico informado. Na entrada de buffer intermediário
`swiotlb_tbl_map_single`, A e N descrevem a origem da transferência.
O veto ocorre antes da reserva dos slots e da cópia inicial. O mesmo
predicado vale nas duas direções. As APIs preservam suas convenções de erro.

O detalhamento por função e os testes estão em `kernel/linux-6.12/README.md`
e `kernel/linux-6.12/iommu-rx-pool.patch`. A propriedade global continua
dependente da cobertura das rotas restantes e da integração do alocador.

## Predicado executado pelo backend ARMv7s

Sejam A o endereço físico inicial do pedido, S o tamanho da página, C a
quantidade e R o intervalo da reserva criada no boot. Antes da primeira
escrita de tabela, o backend de descritores curtos consulta o predicado
comum. Com R ativo, vetam-se o produto S×C irrepresentável, o intervalo
de bytes irrepresentável ou uma interseção não vazia de [A,A+S×C) com R.
A representação matemática do limite superior é sem overflow. O código
usa diferenças e multiplicação verificada. O veto vale para leitura e
escrita, devolve -EPERM e preserva o contador de bytes mapeados.
O caminho de referência está em `kernel/linux-6.12/iommu-rx-pool.patch`.

## Fronteira da propriedade

O predicado de admissão de plataforma de R1/R2 (`evaluate_dma`) e as sondas
CPU de `verify_secret_mapping` não demonstram a propriedade abaixo. Seu
valor verdadeiro permanece uma precondição, nunca uma prova de R3.

Para uma alocação (a), sejam:

- (P_a): conjunto de páginas físicas que podem conter a matriz e os
  intermediários dessa alocação. A implementação deve incluir todas as páginas
  do mapeamento, inclusive metadados, alinhamento e caudas de página.
- (D(t)): todos os contextos de tradução DMA ativos ou ativáveis no instante
  (t), incluindo domínios normais, aninhados e associações PASID/SVA.
- (M_d(t)): páginas alcançáveis para **leitura ou escrita** por (d), após
  considerar entradas em tabelas e traduções ainda utilizáveis em IOTLB,
  caches de contexto e ATC/ATS do dispositivo.
- (U(t)): páginas alcançáveis por caminhos que contornam essa tradução,
  como DMA direto, domínios identity e roteamento não coberto pela IOMMU.
- (t_A): publicação da alocação para o código que pode escrever segredos.
- (t_Z): término da limpeza de todos os bytes e da drenagem das referências
  que poderiam voltar a escrever segredos nessas páginas.
- (t_R): liberação das páginas para reutilização fora do provedor.

O requisito é:

\[
  E(a,t) \equiv
  P_a \cap \left(U(t) \cup \bigcup_{d\in D(t)}M_d(t)\right)=\varnothing,
  \qquad
  \forall t\in[t_A,t_R],\quad E(a,t),\quad t_A<t_Z\le t_R.
\]

O domínio temporal é contínuo: não basta observar (E) nos instantes de
polling. A adição de um domínio a (D(t)), uma nova tradução, mudança de
domínio ou ativação de DMA deve preservar o invariante **antes** de produzir
efeitos no hardware. Notificação posterior serve para interromper o trabalho;
não pode reparar uma exposição já ocorrida.

`memfd_secret`, `MADV_DONTDUMP`, `MADV_DONTFORK`, `VM_LOCKED` e recusa de GUP
são propriedades separadas de CPU/VM. Não é válida a implicação

\[
  \operatorname{Secretmem}(a)\land\operatorname{GUPDenied}(a)
  \Longrightarrow E(a,t).
\]

Este documento tampouco alega que a negação dessa implicação seja uma
demonstração de um acesso DMA bem-sucedido no ambiente atual.

## Estados e linearização obrigatórios

Estados permitidos: `PREPARING`, `PROTECTED`, `REVOKING`, `WIPING`, `RELEASED`
e `QUARANTINED`. Uma identidade de alocação deve ser criada pelo kernel e
vinculada ao objeto de memória e ao proprietário autorizado, não a um PID
reutilizável, ponteiro fornecido pelo cliente ou booleano global.

1. `PREPARING → PROTECTED`: manter (P_a) estável, instalar a política que
   impede mapas futuros, remover mapas anteriores e aguardar conclusão das
   invalidações de todas as traduções utilizáveis. Somente então publicar a
   alocação e estabelecer (t_A). Ordem, bloqueios e inversões de lock devem
   ser demonstrados no kernel-alvo.
2. `PROTECTED → REVOKING`: impedir novos usuários/escritores e alterações
   incompatíveis de topologia. A exclusão permanece vigente. Rejeitar uma
   mudança insegura de domínio, em vez de aceitá-la e tentar limpar depois.
3. `REVOKING → WIPING`: confirmar término das threads, empréstimos e aliases
   que podem escrever segredos. A ausência de um descritor no processo não
   prova ausência de referências no kernel.
4. `WIPING → RELEASED`: executar a política de limpeza do projeto, incluindo
   passagem aleatória e passagem zero, com a exclusão ativa; confirmar a
   limpeza antes de permitir reutilização ou remover a exclusão.
5. Falha de revogação, invalidação ou limpeza leva a `QUARANTINED`: nenhuma
   nova admissão, nenhum retorno das páginas ao alocador geral e nenhuma
   reutilização da mesma identidade como se a operação tivesse terminado.
   O projeto deve definir como terminar com segurança sem prometer uma
   proteção que o hardware já deixou de fornecer.

Morte do processo, `SIGKILL`, fechamento do último descritor, remoção da VMA,
fork, cancelamento e falha durante `mmap` precisam de transições próprias no
kernel. A limpeza de destrutores C++ é insuficiente para a morte do processo.
Um provedor não pode descarregar seu módulo enquanto existirem páginas ou
traduções pendentes. Não se pode usar a falta de observação do processo como
confirmação de limpeza.

## Correspondência com o código atual

| Operação atual | Propriedade comprovável | Parte de R3 ausente |
| --- | --- | --- |
| `platform_dma.cpp::inspect_dma/evaluate_dma` | Inspeção da política visível em sysfs | Relação entre (P_a), todos os domínios e traduções no hardware |
| `secure_memory.c::verify_secret_mapping` | Flags da VMA e recusa GUP com controle positivo | Inventário/revogação de mapas e invalidações IOMMU/ATS |
| `secure_memory.c::rx_dma_reservation_acquire` | Admissão recusada sem ioctl, garantia declarada pelo kernel e propriedades de VMA | Backend de plataforma que prove a exclusão |
| `memory_pool.cpp::Operation::borrow/give_back` | Empréstimo exato, verificação cooperativa e limpeza antes de reutilizar | Impedir toda exposição física durante o empréstimo |
| `drivers/iommu/rx-dma-lease.c::rx_dma_release` | Limpeza no último ref e quarentena no erro de liberação do backend | Garantia física depende do provedor durante todo o ciclo |

As equações da KDF, custo Argon2id, TPM2, bytes de entrada e inversas não
mudam com este contrato operacional. Ele acrescenta uma condição de
admissão e de duração da proteção; não altera a construção criptográfica.
Nenhuma demonstração formal de um kernel existente ou validação física é
declarada.
