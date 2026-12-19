# Proposta #27: recusa de swap e cifragem nas pausas

Antes de abrir entradas secretas, a política do CLI exige
/proc/swaps sem dispositivos ou arquivos ativos, e
memory.swap.max e memory.swap.current iguais a zero no cgroup v2
do processo. O estado é conferido novamente no thread da operação
e nas pausas cifradas entre passes. Um perfil que aceite swap
dm-crypt não foi aberto: verificar que a chave realmente é efêmera
depende da configuração confiável do host. PR_SET_MM não é um
controle de swap. O programa não reconfigura o cgroup, não
desativa swap de outros processos e não sobrescreve setores.

Ao fim de cada passe, com todos os workers já unidos, cifra as
páginas lógicas de 4 KiB da região com ChaCha20-Poly1305 e chave
efêmera em memória protegida. O índice de página determina um
nonce único sob a chave da pausa. A operação verifica as tags
antes de retomar o cálculo; erro ou cancelamento nessa janela
zera a região. O cálculo ativo ainda precisa ver a matriz em
claro, dentro da reserva DMA não paginável. Esta implementação
não é cifragem transparente a cada acesso nem mantém a chave
somente em registrador. No CLI, já se exige TME/SME ativo no host
físico ou atestação de convidado compatível antes de ler segredos.
Essa proteção atua no limite da RAM durante o cálculo, não mantém
operandos cifrados dentro da CPU nem comprova cobertura do lease.
O ChaCha20-Poly1305 nas pausas é uma camada adicional.

A política é por operação do CLI. Uma aplicação que embuta o
engine precisa estabelecer seu próprio isolamento e registrar
o mesmo hook de pausa, se necessário.

Referência: [cgroup v2 no Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html).
