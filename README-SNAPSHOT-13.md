# Proposta #13: salt com CPU, geração da VM e contador persistente

O salt continua com 1.280 bytes. Mantém o CSPRNG local e acrescenta
32 bytes obtidos da CPU, com tentativas limitadas por palavra:
RDSEED se disponível, RDRAND como fallback. Se ambos falharem, não
há salt. RDTSCP observa avanço na mesma CPU lógica; migração durante
a coleta ou regressão observada interrompem a operação. O TSC não
é contabilizado como entropia, prova de tempo físico ou recurso
não virtualizável.

Em VM reconhecida, o VMGenID e o relay Ed25519 da #39 são obrigatórios.
O desafio do relay combina o identificador de geração, o CSPRNG,
a amostra da CPU e TSC. A resposta deve ser assinada e corresponder
ao desafio e à geração. Execute o serviço autenticado de seed num
host separado do snapshot. Não há fallback silencioso em VM.
As guardas da geração são reaplicadas durante a geração do salt e
no caminho de publicação de `seal`.

## Cadastro do testemunho do TPM

Configure os dados de provisionamento existentes
`RXC_TPM_NV_INDEX` e `RXC_TPM_NV_NAME`. Aponte
`RXC_TPM_COUNTER_STATE` para um caminho absoluto novo em diretório
privado, persistente e confiável. Use um único arquivo para todos
os processos que usam o mesmo índice do TPM. Cadastre com
`randomx-cifra salt-enroll-counter`: o comando lê o valor do índice
provisionado e cria o testemunho sem substituir um existente.

Por geração, o processo bloqueia o testemunho, compara seu último
valor com o próprio TPM **antes** do incremento, verifica o avanço,
grava o valor novo e sincroniza o arquivo antes de liberar o salt.
A comparação usa o nome fixado do índice NV. Se faltar o registro,
ele estiver truncado ou houver divergência, o processo recusa. Se
uma falha ocorrer depois do incremento e antes da persistência, não
recrie o testemunho por conveniência: preserve o arquivo e reconcilie
a falha de implantação. Não há tentativa automática de reparar estado
ambíguo. Reserve um índice exclusivo e não manipule o arquivo ou o
índice fora desta política.

O TPM precisa permanecer fora do estado retrocedido, ou ter sua
persistência protegida pelo administrador de uma forma que a VM não
controle. Se o disco **e** o TPM retornarem ao mesmo estado, a
comparação local não detecta isso sozinha. O hipervisor pode
virtualizar TSC/RDRAND, esconder sua presença ou intervir entre
checagens; esta mudança não promete resistir a um hipervisor que
controla todos os componentes. O formato RXCIFR15 e a abertura de
arquivos antigos não mudam: o salt efetivo continua no envelope.

`make -f Makefile.cifra salt-clock-test hardware-counter-test
signed-seed-test instance-entropy-test` exercita salt, fixtures
de VM, assinatura Ed25519, arquivos reais com TPM simulado e
recusa antes do incremento. A validação com snapshot e com TPM
externo ao snapshot continua sendo tarefa do host real.
