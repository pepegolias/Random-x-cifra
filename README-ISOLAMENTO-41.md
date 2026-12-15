# Proposta #41: reduzir a superfície de syscalls do Argon2id

A #41 é uma alteração operacional: não muda equações, entradas, saídas,
parâmetros do Argon2id nem bytes do formato RXCIFR15. Sua base inclui a #40.

- **Syscalls diretas:** o backend LP64 existente usa `syscall` em x86-64
  e `svc` em AArch64 para as operações críticas de entropia, tempo e
  memória. A proteção e a desproteção da página de guarda da pilha
  passam a usar o mesmo backend. Isso reduz a dependência de wrappers
  de libc nesses pontos, mas não protege um processo cujo código,
  bibliotecas ou kernel já foram comprometidos.
- **NO_NEW_PRIVS:** preservado antes de processar credenciais. A
  instalação do filtro confere o estado no próprio worker pela ABI
  direta. Se não puder confirmar a flag ou instalar o filtro, o worker
  recusa trabalho.
- **Seccomp BPF:** ativado depois da criação da thread e da afinidade,
  antes de cada worker preencher seu segmento. O filtro valida a
  arquitetura. Aceita futex, getrandom para a limpeza, as chamadas
  necessárias à entrega/retorno de sinais, saída da thread/processo e
  `write` limitado ao descritor 2 para diagnóstico fatal. Por padrão,
  qualquer outra syscall termina o processo via `SECCOMP_RET_KILL_PROCESS`
  (o kernel reporta SIGSYS, não SIGKILL). A verificação de disponibilidade
  de KILL_PROCESS ocorre antes de instalar a política.
- **Monitor de DMA:** em cada ponto de verificação já existente, o
  worker espera o coordenador consultar o monitor real. Solicitações
  simultâneas podem compartilhar a mesma verificação, mas nenhum worker
  prossegue sem um resultado posterior à sua própria solicitação.
  Falhas de monitor e de inicialização interrompem a operação; os
  workers iniciados são aguardados antes de limpar a matriz. Uma morte
  abrupta pelo kernel não garante a execução de limpeza em userspace.
- **Sinais e depuração:** no CLI, um tratador com `SA_SIGINFO` descarta
  notificações `SIGTRAP` de espaço de usuário (`kill`, `tgkill`,
  `sigqueue`), incluindo durante a KDF. Não bloqueia todo `SIGTRAP` na
  máscara da thread: traps reais de CPU e origens não reconhecidas
  interrompem o processo inteiro com status 133, sem tentar retomar nem
  prometer limpeza de userspace. O tratador herda o uso da pilha
  alternativa onde ela já está instalada e não muda a política da
  biblioteca quando usada por outros processos. `SIGINT` permanece
  como cancelamento cooperativo e o Linux não permite mascarar
  `SIGSTOP`. Seccomp restringe as syscalls **feitas pelo worker**;
  não controla `ptrace` de outro processo nem substitui SELinux
  ou outras restrições do host. Preserva-se `PR_SET_DUMPABLE=0`.


O isolamento cobre os workers que preenchem blocos, inclusive no
preenchimento do cache RandomX que usa `fill_parallel`. Não é um sandbox
para o CLI inteiro: preparação dos dados do Argon2id, finalização, outras
etapas da cifra e verificação de DMA continuam no coordenador.

## Verificação

`make -f Makefile.cifra trap-guard-test` testa entrega de SIGTRAP por software e por CPU em processos descartáveis, incluindo encerramento sob seccomp.

`make -f Makefile.cifra kdf-seccomp-test no-new-privs-test` exercita
negações reais do kernel em subprocessos locais, cancelamento e falhas
injetadas de preparação, e igualdade dos blocos com um oráculo escalar.
O teste do oráculo substitui o monitor do host e o inventário de CPUs
físicas, mas usa afinidade e memória bloqueada reais. Os testes com
substituições não qualificam a plataforma física. A instalação e a
validação de ponta a ponta em host compatível com o monitor DMA,
validação em AArch64 e medição do custo da coordenação ainda são
pendentes.

## SIGSTOP de outros processos e limpeza após interrupção

A política opcional do host em [deploy/selinux](deploy/selinux/README.md)
controla quem pode **enviar** SIGSTOP à cifra. Um SIGSTOP aceito apenas
pausa o processo; não libera páginas nem executa sua limpeza.

A limpeza anterior permanece. Em saídas normais e falhas tratadas,
`rx_secure_wipe` sobrescreve as regiões protegidas com bytes do CSPRNG
e depois zeros. A pilha privada do worker é limpa após o join; erros
de preenchimento limpam a matriz depois de aguardar os workers.
Agora SIGTERM e SIGINT também são observados no preenchimento, nos
pontos cooperativos de checagem que já existiam. O tratador só marca
uma flag atômica sem locks; a limpeza roda fora do tratador.

Se o processo não puder executar mais código (SIGKILL, falha fatal
ou morte do processo pelo filtro), não há promessa de limpeza em
userspace. O pool DMA do patch Linux 6.12 já tem sua própria zeragem
na liberação da última referência, após as referências dos
mapeamentos, mesmo se o processo morreu. O Linux 6.12 também zera as
páginas do `memfd_secret` ao liberar o folio. Essas garantias não
cobrem toda a RAM. Nos hosts-alvo, `init_on_free=1` acrescenta zeragem
quando o alocador libera páginas e objetos; não é uma limpeza
instantânea nem cobre perda de energia, snapshots ou dumps do
hipervisor. Não foi alterada a configuração de boot de nenhum host.
