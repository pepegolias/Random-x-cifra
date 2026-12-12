# Proposta #17 — coordenação de energia no CLI Linux

Antes de abrir entradas secretas ou criar estado criptográfico, o CLI exige
um inibidor logind de suspensão e desligamento no modo block. O auxiliar
não recebe argumentos do usuário nem descritores de segredo; seu canal
dedicado transporta apenas a confirmação de aquisição. A trava permanece
até terminar o worker e sua limpeza. Ajuda, versão e leitura de metadados
públicos não precisam do inibidor. Sem logind funcional e autorização a
operação sensível recusa iniciar.

A perda do auxiliar ou um salto de relógio compatível com suspensão
revoga a operação. Os checkpoints existentes de DMA, KDF, CTR, AEAD, WAV
e publicação propagam o cancelamento. SIGPWR só sinaliza; a limpeza não
é executada no handler. O processo não retoma estado de uma operação
revogada; deve-se iniciar nova operação e reapresentar as credenciais.

Mudança operacional, sem modificar o salt persistido, as equações
criptográficas ou o contêiner RXCIFR15. Vale para o CLI, não força logind
num programa separado que use apenas a biblioteca. Não garante limpeza
antes de reset forçado, perda de energia, suspensão do host da VM ou ação
privilegiada que ignore o inibidor. O marcador efêmero de 32 bytes fica apenas na RAM do processo e é zerado na finalização. Não é um registrador de hardware nem prova que a RAM perde conteúdo num reset forçado. Não integra a KDF nem muda o salt persistido. Testes são sintéticos; qualificação real
do host é separada.

## Invariante operacional

Se L(t) indica o inibidor ativo e S(t) indica a presença de estado
sensível do processo, a execução cooperativa exige S(t) => L(t).
A ordem normal é adquirir L, criar S, finalizar e limpar S, liberar L.
Perda observada do inibidor ou anomalia de relógio tornam a revogação
irreversível para aquela execução; o próximo comando deriva do início.
O modelo não implica que a detecção ocorre antes de um evento que o
host força fora de logind.

## Suspensão coordenada

Antes de suspender normalmente, solicite a limpeza com o mesmo usuário
que executa a cifra: `randomx-cifra --prepare-sleep PID`. O comando
oportuniza o cancelamento nos checkpoints e espera um reconhecimento
enviado somente depois de o worker sair, a limpeza coordenada terminar
e o marcador efêmero ser zerado. Sem reconhecimento, o comando falha:
não proceda com a suspensão. O comando não suspende a máquina, não
altera serviços e não instala ganchos de sistema. Pedidos normais
diretos ao logind continuam bloqueados durante a operação. A política
do host ou um script do operador pode chamar o comando antes de pedir
a transição, sem desativar a trava e sem distinguir variantes R3.
