# Invariantes de memória e admissão — revisão #34/#38

Este documento descreve a implementação de avaliação derivada da v15.1.0,
arquivo com SHA-256
`dc6e5d1bf244109d10c3c99626368fc6efd2f679a0141db0fa016eaa1420ea5c`.
Não altera as equações criptográficas da base nem promove esta cópia sobre a
v15.2 histórica ainda não recuperada. Seu objeto são precondições operacionais
adicionais; resultados matemáticos da cifra permanecem os da base quando essas
precondições são satisfeitas.

## 1. Geometria e ordem de proteção

Seja o tamanho de página nativa:

\[
P = \operatorname{sysconf}(\_SC\_PAGESIZE) = 4096\ \text{bytes}.
\]

Qualquer valor diferente impede a inicialização. Para uma requisição de
alocação de \(n\) bytes, definem-se:

\[
n' = \max(n,1),\qquad
R = P\left\lceil\frac{n'}{P}\right\rceil,\qquad
L = P + R.
\]

\(R\) é o tamanho arredondado do payload e \(L\) inclui a página de metadados.
O código verifica os limites antes de somar ou arredondar; comprimentos que
poderiam transbordar `size_t` são recusados. Se \(b\) é o início do mapeamento,
o ponteiro devolvido é \(b+P\).

A ordem obrigatória de inicialização, considerando somente passos com sucesso,
é:

\[
P=4096
\;\to\;\text{dumps desativados}
\;\to\;\operatorname{SET\_THP\_DISABLE}(1)=0
\;\to\;\operatorname{GET\_THP\_DISABLE}()=1
\;\to\;\operatorname{mlockall}(MCL\_CURRENT\lor MCL\_FUTURE)=0.
\]

A inspeção diagnóstica de sysfs e `MADV_DONTDUMP` nos mapeamentos graváveis
observados ocorrem antes de `mlockall`. O estado global `always`, `madvise` ou
`never` não substitui a verificação da política do processo. O processo é
configurado antes de `MCL_FUTURE` para impedir que faltas induzidas pelo bloqueio
futuro antecedam a desativação de THP.

Para um intervalo existente de endereço \(a\) e comprimento \(n>0\), a região
coberta pelas chamadas de proteção é:

\[
u=P\left\lfloor\frac{a}{P}\right\rfloor,\qquad
S=P\left\lceil\frac{(a-u)+n}{P}\right\rceil.
\]

Endereço nulo com comprimento positivo, transbordamento do intervalo e
transbordamento do arredondamento são recusados. Para \(n=0\), não há região
a proteger. Um intervalo não vazio só é aceito após:

\[
\operatorname{madvise}(u,S,MADV\_NOHUGEPAGE)=0
\land
\operatorname{madvise}(u,S,MADV\_DONTDUMP)=0
\land
\operatorname{mlock}(u,S)=0.
\]

`rx_secure_protect` não efetua stores no intervalo. Essa distinção permite
proteger entradas somente leitura, inclusive literais usados como salt.

## 2. Prefault e preservação de bytes

Somente nos mapeamentos novos de `rx_secure_alloc`, após as proteções, aplica-se
para cada \(i\in\{0,\ldots,L/P-1\}\):

\[
x_i\leftarrow\operatorname{load}_{volatile}(b+iP),\qquad
\operatorname{store}_{volatile}(b+iP,x_i).
\]

A escrita devolve o byte lido. Portanto, para os bytes do payload, antes de seu
uso pelo chamador:

\[
\operatorname{payload}_{depois}
=\operatorname{payload}_{antes}
=0^{8R}.
\]

O cabeçalho do alocador é preenchido após essa passagem; seus campos não fazem
parte da afirmação de payload zerado. Na liberação, payload e metadados mantêm
a sequência CSPRNG seguida de zeros, e somente depois ocorre `munmap`.

Essas invariantes descrevem proteção e acesso inicial a cada página. Não
implicam latência uniforme de TLB, residência de todas as traduções no TLB,
ausência de evicções ou divisão de hugepages preexistentes.

## 3. Predicado de admissão DMA

Seja \(G\) o inventário de grupos IOMMU e \(N_g\) o número de dispositivos do
grupo \(g\). Os nomes dos grupos devem ser válidos e únicos; a listagem de
dispositivos deve ser legível para todos eles. Defina:

\[
G_+=\{g\in G:N_g>0\},\qquad
\mathcal{T}=\{\texttt{DMA},\texttt{DMA-FQ},\texttt{blocked}\}.
\]

O predicado IOMMU implementado é:

\[
I = \operatorname{InventarioLegivelValido}(G)
\land |G_+|>0
\land\bigwedge_{g\in G}\operatorname{DispositivosLegiveis}(g)
\land\bigwedge_{g\in G_+}
  \left(\operatorname{TipoLegivel}(g)\land\operatorname{tipo}(g)\in\mathcal{T}\right).
\]

Grupos vazios não satisfazem sozinhos a exigência de existência e não exigem
um tipo aceito. Tipos `identity`, desconhecidos, ilegíveis ou ausentes em um
grupo populado impedem a admissão.

Para Thunderbolt, sejam \(D\) os domínios enumerados, \(O\) a quantidade de
outras entradas de dispositivos e \(A\) a ausência confirmada do barramento:
o caminho de dispositivos está ausente e a leitura válida de `/sys/bus` não
contém `thunderbolt`. Defina:

\[
B = A\ \lor\left[
\operatorname{InventarioLegivelValido}(D,O)
\land (|D|>0\lor O=0)
\land\bigwedge_{d\in D}
  \left(\operatorname{SegurancaLegivel}(d)
  \land\operatorname{security}(d)\in\{\texttt{user},\texttt{secure}\}\right)
\right].
\]

Nomes de domínio devem seguir o formato numérico `domainN`, sem duplicatas.
Erro de acesso não é evidência de ausência. Um inventário legível totalmente
vazio satisfaz o ramo correspondente; um inventário com outras entradas e
nenhum domínio não o satisfaz. Não há comprovação da associação individual de
cada dispositivo a um domínio. O retorno de sucesso é:

\[
\operatorname{DMA\_OK}=I\land B.
\]

Falhas de observação, formatos inválidos e exceções retornam recusa. O código
não escreve em sysfs nem modifica a configuração da plataforma.

## 4. Pontos de aplicação e alcance

Para uma `Operation` nova, o predicado é avaliado antes da fila e novamente
depois de obter admissão e orçamento de memória, imediatamente antes da
alocação do pool. Um contexto aninhado ativo é reutilizado. O predicado também
é avaliado em cada entrada de `randomx_init_cache`, antes da cópia do material
de chave, e em `initCache`, antes de inicializar a matriz interna.

Cada avaliação utiliza uma nova observação \(S(t)\), construída por leituras
sequenciais e sem garantia de atomicidade. A proposição efetivamente
verificada é \(I(S(t))\land B(S(t))\); ela não estabelece
\(\forall t'>t:\operatorname{DMAExcluido}(t')\). Hotplug, mudanças concorrentes
e a correspondência entre domínios de I/O e páginas deste processo não são
controlados por esse predicado. Nem a política Thunderbolt nem o tipo do grupo
atestam, isoladamente, a configuração física do host ou do hipervisor.

RXCIFR15, memória e passes de produção, perfil autenticado de paralelismo e
contador TPM2 permanecem preservados. Os 20 cenários de páginas e os 47 casos
DMA registrados validam comportamentos específicos das políticas e de suas
entradas controladas; não constituem prova de isolamento físico, latência
constante ou roundtrip integral. Demais resultados pertencem ao relatório
final da execução.
