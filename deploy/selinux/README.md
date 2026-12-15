# SELinux: restringir SIGSTOP e bloquear ptrace contra a cifra

`rxc-sigstop.cil` é um fragmento para a política completa do **host**,
não uma política avulsa para instalar na máquina de desenvolvimento.
O bloqueio ocorre na checagem de permissão do kernel, antes de entregar
o sinal. Não muda a semântica de SIGSTOP e não depende de seccomp.

1. Use o Linux com SELinux em modo **enforcing**. Separe a cifra
   (`rxc_cifra_t`) e um supervisor de confiança (`rxc_supervisor_t`)
   em domínios confinados da sua política. Se já definiu os domínios com
   outros nomes, adapte o fragmento. Confira os contextos dos processos
   reais com `ps -eZ`. Não reclassifique outros serviços nesses domínios.
2. Combine o fragmento com a política completa e compile com as
   verificações de `neverallow` ligadas. O `allow` autoriza o supervisor
   no SELinux; as permissões normais do Linux ainda se aplicam. O
   `neverallow` é uma asserção de compilação: não se sobrepõe a um
   `allow` existente em tempo de execução. Se houver conflito, corrija a
   permissão ampla que o originou. Não use `-N` nem domínios permissivos
   para fazer a política passar.
3. Antes de aplicar no host real, teste em um processo descartável no
   domínio da cifra. Confira a política efetiva com
   `sesearch --allow -t rxc_cifra_t -c process -p sigstop`, incluindo
   permissões herdadas por atributos e condicionadas. Com um remetente
   não autorizado, confirme que o kernel nega o envio; com o supervisor
   autorizado, confirme a parada e a retomada conforme a política do
   serviço. Não faça esse teste com dados sensíveis ou num serviço ativo.

Além disso, a lista de remetentes permitidos para `process:ptrace` contra
`rxc_cifra_t` é vazia. A asserção de compilação rejeita até permissões
para o supervisor e para o próprio domínio da cifra. A autorização de
`SIGSTOP` para o supervisor permanece separada. A regra de ptrace não se
aplica a programas em outros domínios de destino nem altera permissões
de outros sinais.

Com a política carregada em modo enforcing, verifique que
`sesearch --allow -t rxc_cifra_t -c process -p ptrace` não retorna
nenhuma regra. Confirme também no host de teste que um depurador
não consegue anexar a um processo descartável executado no domínio da
cifra, nem a partir do domínio supervisor. Não protege contra quem pode
substituir a política ou controlar o kernel/hipervisor. O teste
`make -f Makefile.cifra selinux-sigstop-test` usa libsepol para compilar
políticas sintéticas, inclusive um caso com uma permissão conflitante.
Ele não carrega nada no host.
