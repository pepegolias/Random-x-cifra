# Reserva de memória e veto IOMMU no Linux 6.12

O patch implementa parte de R3 da proposta 38. Quando o kernel com
`CONFIG_IOMMU_RX_POOL=y` reserva RAM com sucesso pelo mecanismo
`reserve_mem` sob o nome `rxcifra`, o kernel registra o endereço físico e o
comprimento durante o boot. Esses campos ficam somente leitura após a
inicialização. A aplicação ainda usa seu pool anterior. Nenhuma capacidade
de exclusão global é oferecida ao alocador Argon2id.

## Regra implementada

Sejam P o endereço físico da reserva, L seu tamanho, A o endereço inicial do
novo mapa, N o número de bytes e M o maior valor representável em
`phys_addr_t`. L e N são expressos em bytes. Sem reserva ou com N igual a
zero, este veto não intervém. Para L e N positivos, o kernel nega o mapa se
qualquer das condições abaixo ocorrer.

- N − 1 > M − A (o último byte não é representável).
- A < P e N − 1 ≥ P − A (o mapa começa antes da reserva e alcança seu início).
- A ≥ P e A − P < L (o primeiro byte já pertence à reserva).

Em mapas por páginas, N é o produto do tamanho da página pela quantidade. Com
reserva ativa, o kernel também nega produtos que não cabem em `size_t`.
Intervalos adjacentes são permitidos. A regra é a mesma para leitura e escrita.

O veto antecede a chamada a `map_pages` em `__iommu_map`. Em
`iommu_map_sg`, todos os segmentos de memória são verificados antes do
primeiro mapeamento dessa chamada. Endereços de barramento já traduzidos
ficam fora dessa verificação. A mesma decisão por intervalo é aplicada nos
callbacks Intel VT-d, AMD v1/v2 e ARM LPAE incluídos no patch. Outras rotas de
backend precisam de auditoria individual.

Na entrada de DMA por página, seja B o endereço físico da página e O o
deslocamento em bytes. Se a reserva está ativa e N > 0, o veto ocorre também
quando B + O não cabe em phys_addr_t. Caso contrário, aplica-se a regra acima
a A = B + O. A entrada por recurso físico usa A diretamente. No caminho
genérico de listas de páginas, todos os segmentos são verificados antes do
primeiro despacho ao backend. O retorno preserva a convenção da API de DMA.

Em swiotlb_tbl_map_single, a mesma regra sobre o endereço físico de origem
e o número de bytes solicitados é avaliada antes de reservar slots e antes
da cópia inicial para o buffer intermediário em qualquer direção. Ela se
aplica a novas solicitações que passam por essas entradas.

## Reprodução em ambiente de desenvolvimento

A revisão foi preparada sobre o tarball oficial `linux-6.12.tar.xz`,
SHA-256 `b1a2562be56e42afb3f8489d4c2a7ac472ac23098f1ef1c1e40da601f54625eb`.
Na raiz de uma cópia limpa dessa versão, confira o patch com
`git apply --check /caminho/iommu-rx-pool.patch` e aplique-o à cópia.
O instalador da cifra não modifica o kernel do host.

Para executar os testes no User-Mode Linux, o ambiente de testes precisa permitir
que o emulador use ptrace nos próprios filhos. Os testes usam um backend que
conta chamadas, uma página-controle e uma reserva feita pelo kernel de teste.

```sh
python3 tools/testing/kunit/kunit.py run --arch=um \
  --kunitconfig=/caminho/kunit.config \
  --kernel_args=reserve_mem=1M:4096:rxcifra 'rx-iommu-pool*'
```

A compilação x86-64 de Intel/AMD e a compilação ARM LPAE via COMPILE_TEST
verificam os objetos. A suíte de UML inclui o núcleo comum, o predicado dos backends, as APIs
de DMA e um pool SWIOTLB exclusivo do teste. O controle positivo usa uma
origem fora da reserva, verifica a cópia de ida e de volta e a devolução do
slot. A suíte usa dispositivos de teste em software.

## Dependências restantes de R3

Faltam um alocador e um lease de kernel que vinculem todos os bytes da KDF
à reserva, admissão segura de todos os dispositivos e domínios e limpeza
antes do reaproveitamento. Também ficam fora da cobertura mapas preexistentes,
identidade e DMA direto, IOTLB/ATC, ATS/PASID/SVA, firmware e transições de
hotplug/reset/suspensão. O agrupamento feito em `iommu_map_sg` não garante
atomicidade em APIs que dividam a lista em chamadas independentes, nem cobre
implementações privadas de bounce que ignorem as entradas verificadas. As
entradas genéricas interceptam novas solicitações de DMA direto através da
API. A capacidade física do dispositivo de acessar RAM por identidade,
operações já em curso e traduções preexistentes permanecem fora do escopo.
O custo criptográfico, o contador TPM2 e as proteções de CPU da aplicação
não dependem desta opção experimental. Validação física e implantação
continuam pendentes.

## ARMv7/v8 com descritores curtos

No Linux 6.12, o callback `arm_v7s_map_pages` aplica o veto também ao
backend ARM de descritores curtos. Para uma requisição válida de endereço
físico A, tamanho de página S e quantidade C, a condição anterior a qualquer
escrita de descritor é `!rx_pool_denies_pages(A, S, C)`. O predicado e a
regra de overflow são os mesmos da seção anterior. A interseção em qualquer
página veta o lote inteiro, preserva o contador de bytes mapeados do chamador
e devolve `-EPERM`. Os atributos de leitura e escrita seguem a mesma regra.

O autoteste de tabelas ARMv7s usa uma reserva de boot alinhada e endereçável
pela configuração de 32 bits. Para leitura e para escrita, solicita um lote
de duas páginas cuja segunda página alcança a reserva, verifica o erro, o
contador e as duas traduções. A mensagem `RX pool veto passed` identifica
a execução desse cenário; a mera compilação do objeto não executa o autoteste.
O patch adicional não oferece uma nova capacidade ao alocador de usuários.

Validação de 9 de dezembro de 2026 em QEMU x86_64, com Linux 6.12 e
o autoteste de tabelas ARMv7s habilitado:

```sh
python3 tools/testing/kunit/kunit.py run --arch=x86_64 \
  --kunitconfig=/caminho/kunit.config \
  --kernel_args=reserve_mem=1M:4096:rxcifra 'rx-iommu-pool*'
```

Os três casos KUnit passaram. O log de boot também registrou
`arm-v7s io-pgtable: selftest: RX pool veto passed for read and write`.
O teste cobre tabelas geradas pelo kernel emulado. A integração do alocador
Argon2id e a validação com periféricos físicos continuam pendentes.

### Diagnóstico de firmware no candidato Intel VT-d

Depois de `iommu-rx-pool.patch`, `dma-lease.patch`, `vtd-pmr.patch`
e `vtd-host-enrollment.patch`, aplique `rxcifra-firmware.patch`.
O atributo somente leitura `rxcifra_firmware` nos grupos IOMMU
relata regiões diretas informadas pelos drivers que intersectam a
reserva. `clear` é um diagnóstico, não atestação. No caminho Intel,
regiões ACPI DMAR/RMRR conflitantes ou inválidas impedem adotar o PMR
antes de inicializar o DMA; a verificação independe de espaço de usuário.
A exigência do lease, a qualificação da máquina e a validação física
de PCIe/Thunderbolt, reset e energia continuam independentes.
