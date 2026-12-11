# Qualificar a própria máquina para o RandomX-Cifra

A qualificação é por **máquina e firmware**, não por lista universal de
modelos. O utilitário monta a identidade do próprio host. O registro de
cobertura é aprovado na implantação e incorporado em um kernel confiável.
No boot, o driver compara a identidade com a imagem instalada e confere
a reserva PMR em todos os remapeadores. Não roda em caso de divergência.

## Limites da confiança

O inventário sozinho não prova que todo o tráfego DMA passa pela IOMMU.
A documentação da máquina e do firmware deve demonstrar, para o host
que você vai usar:

1. Todos os caminhos DMA à RAM são cobertos pelas unidades VT-d do único
   segmento PCI aceito por este candidato. Não há CXL.cache nem outro
   caminho coerente ou direto que escape da proteção.
2. O firmware estabelece um PMR alto para **exatamente** a reserva de
   boot `rxcifra`, mantém a proteção durante o hand-off e não a desliga
   por fora do kernel durante operação, reset de dispositivos ou mudanças
   de topologia. O kernel preserva, mas não programa os registradores.
3. A granularidade do PMR alto daquela plataforma é conhecida por
   documentação. A reserva começa a partir de 4 GiB, usa o alinhamento
   verificado e é grande o bastante para as duas matrizes.
4. A imagem do kernel e a linha de boot são administradas em uma cadeia
   confiável (por exemplo, boot verificado com a imagem assinada pelo
   operador). O perfil é uma política aprovada nesse domínio, não uma
   atestação remota ou proteção contra um administrador hostil.

Sem essas evidências, não aprove o host. A flag DMAR de opt-in, o modelo da
placa e a presença de VT-d são precondições, não prova de cobertura.

## Gerar e usar o perfil

1. No **PC ou servidor de destino**, execute `enroll-vtd-host.py inspect`
   com permissão de leitura do UUID DMI e da tabela ACPI DMAR. O arquivo
   gerado contém somente os hashes da identidade e da tabela, não o UUID
   bruto. Um ambiente virtual é recusado.
2. Depois da análise, mantenha um JSON privado com os campos do inventário,
   mais `high_pmr_granule_bytes` (inteiro) e `coverage_evidence` (objeto).
   Os quatro campos de `coverage_evidence` são
   `all_dma_ingress_covered`, `no_coherent_or_other_bypass`,
   `pmr_retention_and_firmware` e `granule_source`. Cada campo deve registrar
   evidência textual rastreável. O utilitário não reivindica que a descrição
   seja verdadeira: essa responsabilidade é de quem aprova a imagem.
3. Rode `enroll-vtd-host.py config registro-revisado.json` no mesmo host.
   O comando recusa evidência referente a outro host ou DMAR e imprime um
   fragmento para incorporar ao `.config` da imagem confiável do Linux 6.12.
   Não instala a imagem, não recupera segredos e não altera o firmware.
4. Aplique os patches `iommu-rx-pool.patch`, `dma-lease.patch`,
   `vtd-pmr.patch` e `vtd-host-enrollment.patch` nessa ordem, habilite
   `CONFIG_IOMMU_RX_POOL` e `CONFIG_IOMMU_RX_DMA_LEASE`, incorpore o
   fragmento e valide a implantação antes do uso. Sem perfil, sem PMR
   válido ou com uma mudança de identidade, não há empréstimo.
5. Atualização de BIOS/microcódigo ou alteração da topologia exige
   nova revisão. O kernel também revalida os registros antes de cada
   empréstimo e congela a topologia das unidades de remapeamento após
   qualificar a configuração.

A assinatura da imagem, a aprovação do registro e o teste de proteção e
vida útil numa máquina física são etapas de implantação, ainda **não
executadas**. Valide com dados sintéticos, não com material secreto.
