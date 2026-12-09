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
verificam os objetos. A execução em UML exercita o núcleo comum e o predicado
de backend. Ela não exercita os drivers com periféricos físicos.

## Dependências restantes de R3

Faltam um alocador e um lease de kernel que vinculem todos os bytes da KDF
à reserva, admissão segura de todos os dispositivos e domínios e limpeza
antes do reaproveitamento. Também ficam fora da cobertura mapas preexistentes,
identidade e DMA direto, IOTLB/ATC, ATS/PASID/SVA, firmware e transições de
hotplug/reset/suspensão. O agrupamento feito em `iommu_map_sg` não garante
atomicidade em APIs que dividam a lista em chamadas independentes, nem evita
cópias para buffers de bounce (incluindo SWIOTLB) antes de mapear.
O custo criptográfico, o contador TPM2 e as proteções de CPU da aplicação
não dependem desta opção experimental. Validação física e implantação
continuam pendentes.
