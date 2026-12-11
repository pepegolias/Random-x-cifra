# Intel VT-d: adoção de uma reserva protegida por PMR

Em uma cópia limpa de Linux 6.12, aplique `iommu-rx-pool.patch`,
`dma-lease.patch` e `vtd-pmr.patch`, nessa ordem. O último adiciona a
implementação Intel com `CONFIG_INTEL_IOMMU_RX_DMA_PMR`. Não instala nem
altera o kernel em execução.

## O que o driver faz

O código adota somente um PMR alto já configurado pelo firmware para
**exatamente** a reserva `rxcifra`. Ele não reprograma registradores PMR,
não alarga a cobertura e não preserva um PMR baixo ativo de terceiros.
Exige versão arquitetural VT-d 2 ou superior, capacidade de PMR alto e
drenagem de leituras/escritas. Confere os registradores e a tradução em
todos os remapeadores do segmento PCI 0, com uma unidade de cobertura
geral e sem ignorar unidades de escopo específico.

Após adotar o PMR, a rotina normal do Intel VT-d não o desliga nesta
inicialização. O bloqueio de hotplug de unidades DRHD é serializado com
a admissão. A reserva permanece protegida durante a limpeza; um erro de
verificação mantém a reserva em quarentena, em vez de liberá-la. O
bloqueio de suspensão/hibernação do patch de empréstimos continua ativo.

## Condição de habilitação

A presença de PMR e de Intel VT-d não comprova a topologia de uma placa.
O [perfil por host](ENROLL-VT-D-HOST.md) é incorporado ao kernel confiável
de implantação. Ele só habilita a preservação se a identidade do host
corresponder no boot e a região já estiver protegida em todas as unidades.
O perfil padrão é vazio e não aprova máquina alguma. A versão 1 de VT-d
fica fora do escopo.

Referência primária: [Intel VT-d, rev. 5.0, §11.4.8 (PMR)](https://cdrdv2-public.intel.com/831418/vt-directed-io-spec.pdf#page=282).

## Evidências

- Linux 6.12 x86-64: compilaram `rx-vtd-pmr.o`, `iommu.o`, `dmar.o`
  e `rx-dma-lease.o`, com a opção Intel habilitada.
- O link relocável confirmou que o pin/unpin Intel substitui os
  stubs genéricos. Não houve boot do kernel modificado.
- O teste `test-vtd-pmr-extent.c` passou 12 casos de verificação do
  intervalo, usando o mesmo predicado compilado no driver. Não acessa
  hardware, MMIO nem dispositivos.
- **Hardware real:** não executado. Validar em placa e firmware
  qualificados, com dados sintéticos e os critérios em `DMA-LEASE.md`.

## Atualização: qualificação por máquina

O quarto patch, `vtd-host-enrollment.patch`, substitui o hook genérico por
um perfil de implantação incorporado à imagem. Veja
[como qualificar o próprio host](ENROLL-VT-D-HOST.md). Não há placa
previamente aprovada e o kernel sem perfil continua recusando. O teste
de hardware e a aprovação de um host real são independentes do código.
