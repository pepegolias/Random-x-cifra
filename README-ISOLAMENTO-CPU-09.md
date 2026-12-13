# Proposta #09: admitir apenas núcleos sem concorrência SMT

- A seleção cruza a afinidade do processo, a lista `online` de todo o
  host e `thread_siblings_list` de cada núcleo. Uma irmã online é motivo
  de recusa mesmo fora da afinidade da cifra. Uma thread que parece
  ociosa não conta como offline.
- Reserve uma CPU física elegível a mais que o número de faixas
  gravado na política. Os workers são fixados nos núcleos selecionados;
  o coordenador que faz a monitorização de I/O ocupa outro núcleo.
  A afinidade original do coordenador é restaurada, e a seleção é
  verificada de novo antes de aceitar a matriz. Perfis antigos continuam
  recuperáveis em um host que disponha dos núcleos necessários.
- O caminho x86-64 usa `lfence` antes da resolução do bloco seguinte
  e após sua gravação. Mantém as proteções de compilação de controle
  de fluxo que já existiam. Não se afirma que a barreira elimina toda
  especulação, nem que ela substitui isolamento físico.
- Antes do filtro seccomp, os workers e o coordenador verificam a
  mitigação de desvios indiretos do Linux. Se está disponível por
  thread, pedem `PR_SPEC_FORCE_DISABLE` e confirmam por leitura. Se a
  mitigação estiver desativada e não puder ser imposta, a cifra recusa
  o preenchimento. Não há rotina artificial de treinamento de
  branches ou garantia de esvaziar todo preditor nem todas as estruturas
  BHB. A política e as transições do kernel são a fronteira suportada.

## Implantação

Rode `randomx-cifra --security-check` no host após configurar as
mitigações. Ele sinaliza quando o SMT global está ativo e recusa um
perfil sem núcleos suficientes com irmãs offline. Não muda configurações
globais da máquina. Use firmware ou a configuração Linux de um host
dedicado para desligar SMT quando necessário; ajuste a afinidade ou o
cpuset do serviço para incluir o coordenador e os núcleos dos workers.
Afinidade não impede que outros processos usem os mesmos CPUs em
momentos diferentes; para reservar dedicação, use partições de cpuset
no host. A aplicação não controla CPU hotplug concorrente nem o
hipervisor; requer configuração estável e confiável.

A recusa de mitigação não é resolvida apagando ou reduzindo o tamanho
da política criptográfica. O administrador pode configurar o kernel
e verificar sua política de Spectre v2 e BHI. Consulte a
[documentação do kernel sobre Spectre](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
e a [interface de controle](https://docs.kernel.org/userspace-api/spec_ctrl.html).

A mudança não altera Argon2id, KDK ou o formato da cifra. Os testes
locais incluem listas sintéticas de SMT, recusa de mitigação ausente
e equivalência de blocos com a referência escalar. Não qualificam um
host real nem AArch64, e não medem vazamento físico.
