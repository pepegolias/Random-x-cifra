# Proposta #38: implantação e critérios de aceitação

**Não implantar a versão atual como proteção DMA integral.** O preflight observa
a política exposta pelo kernel; o monitor interrompe o processamento diante de
mudanças detectadas. Nenhum dos dois prova que a memória Argon2id está fora do
alcance dos periféricos.

## Preparação do host

- No UEFI, habilite o remapeamento DMA da plataforma (por exemplo, Intel VT-d
  ou AMD-Vi). Desative no firmware os barramentos externos não utilizados,
  inclusive tunelamento PCIe por Thunderbolt/USB4 quando não for necessário.
- Quando Thunderbolt com tunelamento PCIe for necessário, configure e confira
  autorização de usuário (SL1, `user`) ou conexão segura (SL2, `secure`).
  Não trate SL0, identidade ou passthrough como política aceitável.
- Verifique a configuração no host final, inclusive após inicialização,
  suspensão e retomada. A visão de um contêiner ou de um convidado não
  substitui a verificação da política aplicada no host.

## Critérios para liberação

| Requisito | Evidência necessária |
| --- | --- |
| R1: IOMMU | Admissão recusada sem IOMMU verificável e diante de grupos ou domínios incompatíveis. |
| R2: Thunderbolt | Política SL1/SL2 em cada domínio presente; ausência só vale se puder ser verificada. |
| R3: reserva física | O alocador da KDF precisa obter do kernel um objeto que vincule o pool a páginas excluídas de DMA. Essas páginas não podem ser compartilhadas com drivers de rede/GPU ou incluídas em mapas de periféricos. A exclusão deve durar até a drenagem de referências, a limpeza e a liberação. |
| R4: mudanças em execução | Confirmar cancelamento e limpeza diante de alteração relevante; não usar uma notificação posterior como substituto da prevenção de R3. |

O patch inicial de Linux 6.12 bloqueia novos mapeamentos nos caminhos
documentados. O candidato agora exige uma reserva DMA fornecida pelo kernel
para as matrizes principal e de cache, sem alternativa em `memfd_secret`.
Sem backend verificável, o kernel recusa o empréstimo antes de expor páginas.
Veja [integração do provedor e pendências](kernel/linux-6.12/DMA-LEASE.md)
e o [contrato de exclusão](EQUACOES-DMA-EXCLUSION-CONTRACT.md). Testes
sintéticos, compilação e validação física são evidências distintas.
