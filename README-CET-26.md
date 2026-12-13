# Proposta #26: fluxo de controle e pilha de sinais

O ELF solicita Shadow Stack (SHSTK) para o próprio processo. Em host
compatível, a glibc com CET ativa o recurso automaticamente no startup,
antes de chegar ao código da cifra. Isso não muda configurações globais,
não exige root e não tenta ativar CET dentro de uma função C em execução.
O build hermético exige glibc com startup CET (glibc 2.39 ou posterior com
`--enable-cet`); o link rejeita uma libc estática que ignore o pedido.
No build dinâmico, a glibc decide de acordo com a compatibilidade das
dependências e a política do carregador. Não se força o tunable `on`,
pois ele pula a avaliação de compatibilidade das bibliotecas.

O CLI trava e confirma a proteção por thread antes de ler segredos.
`--cet-check` confere ativação no startup, trava o recurso e verifica que
uma thread nova herda a proteção, sem ler chaves. A operação é recusada
se faltar suporte da CPU, do Linux ou do runtime, ou se a política
do host desativar SHSTK. O binário não muda BIOS, parâmetros de boot ou
configurações do kernel. Em um host qualificado, teste o startup
padrão com `python3 tests/cifra/cet_startup.py /caminho/do/randomx-cifra active`.

A compilação usa -fcf-protection=full, marca SHSTK no ELF e
mantém ENDBR64 nos pontos de entrada Assembly do núcleo. O perfil
CET usa o caminho interpretado do RandomX e não combina retpolines
de retorno com Shadow Stack; continua exigindo as mitigações
SSBD, de salto indireto e BHI do kernel. Compatibilidade com
ENDBR não equivale a IBT de usuário habilitado: o kernel Linux
padrão oferece SHSTK de usuário e IBT do kernel.

A pilha alternativa de sinais é bloqueada, tem página de guarda
e é apagada no encerramento. Os handlers só pedem cancelamento.
O compilador conserva seus canários de pilha; cada tarefa
Argon2id também recebe um canário aleatório adicional, verificado
ao terminar. Não se altera o canário TLS da libc com frames ativos.

Referência: [CET Shadow Stack no kernel Linux](https://docs.kernel.org/arch/x86/shstk.html).
