# Observação durante reserva de IV e acesso ao keyring — #38.R4

Esta extensão altera as precondições operacionais e o agendamento cooperativo.
Não muda a cifra, os custos Argon2id, o formato do journal ou a sequência
matemática de IVs. Complementa as equações canônicas da #38 e o código
`source/cifra/iv_journal.hpp` e `source/cifra/security.cpp`.

## Estado anterior e nova condição

Antes, `flock(LOCK_EX)` e a aquisição de `state_mutex` podiam aguardar sem
consultar o observador, mesmo com chave, plaintext ou pepper vivos. Seja W o
estado do observador: W=ok ou W=falha latente. Cada fronteira executável só pode
prosseguir se C(W) terminar com sucesso. Ao falhar, a exceção desenrola os
objetos protegidos do chamador e libera os descritores e locks da reserva.

A aquisição agora aplica:

    C(W) -> tentativa não bloqueante -> C(W)
    ocupado -> C(W) -> nanosleep solicitado <= 50 ms -> C(W) -> nova tentativa

`EINTR` é retomado com nova observação. O prazo cooperativo da reserva de IV é de 30 s.
Os 50 ms limitam a pausa solicitada entre tentativas;
não limitam o escalonador, a duração de uma chamada de sistema ou a varredura
do observador. Isto não é uma garantia de tempo real ou exclusão física de DMA.

O journal recebe obrigatoriamente o callback do observador que já protege
`seal`, incluindo sua condição de interrupção. O keyring cria seu próprio
DmaWatch antes de tentar o mutex local, mantendo-o até terminar a seção
crítica, sem exigir alocar a matriz Argon2id para observar a espera.

## Reserva monotônica

Para uma identidade A e registros válidos (A,0),...,(A,k-1), a próxima reserva
é k. O estado continua limitado a 64 MiB, com header de 8 bytes e registros
`IV_ASSIGNMENT_SIZE+4` bytes. As operações de leitura são divididas em pedidos
até 64 KiB; cada registro é precedido por C(W). A reserva observa o cancelamento entre escritas parciais. Após a última
escrita completa, guarda o primeiro erro do observador e sincroniza o arquivo e
o diretório antes de propagá-lo. Um erro de sincronização impede a cifragem.

    retornar k => append(A,k) + fsync(journal) + fsync(diretório) + C(W)
    falha depois do append => nunca retirar/reutilizar k
    registro parcial => rejeitar o journal até diagnóstico

Não se retrocede um contador já gravado para compensar uma operação de
cifragem interrompida. Assim uma reserva pode ser consumida sem produzir
ciphertext, conservando a propriedade de não reutilização. A durabilidade
segue as garantias do sistema de arquivos para fsync; não se afirma atomicidade
de queda de energia além delas.

## Recursos e efeitos laterais

Um descritor aberto recebe um proprietário RAII antes de um callback poder
lançar exceção. Isto inclui o staging, a reabertura do journal e o diretório.
Nenhum callback de observação é executado durante os destruidores de limpeza.

No keyring, chamadas observadas preservam o errno original. Depois de add_key,
o identificador é retido antes do check posterior; falha do observador ou de
SETPERM executa REVOKE e UNLINK incondicionalmente, sem consultar novamente o
observador já falho. Falha ao criar o registro de confiança também revoga o
pepper criado nessa transação. Uma atualização de piso que já chegou ao kernel
não é desfeita por falha posterior da observação.

## Evidência e limites

`source/tests/cifra/iv_journal_dma.cpp` exercita journal e serialização reais,
locks entre processos, exceções em todas as fronteiras de criação, errno,
EINTR/short I/O, append parcial, e ausência de reutilização após aborto.
`source/tests/cifra/security_lock_dma.cpp` exercita mutex real entre threads,
flock real entre processos, todas as fronteiras de aquisição e rollback de
keyctl com falha do observador. As memórias, eventos e keyctl são substituições
exclusivas dos executáveis de teste e usam apenas valores sintéticos.

Essas verificações não implementam #38.R3 nem demonstram acesso DMA físico
negado. Syscalls de arquivos e keyring podem bloquear internamente: as novas
fronteiras observam o evento assim que eles retornam. Os requisitos de hardware,
páginas de 4 KiB, AVX2/CLFLUSH, TPM2 e custos continuam intactos.

## Gate e busca do nonce PoW

Antes, depois de consultar o piso de política, a busca do nonce podia percorrer
um número arbitrário de candidatos sem consultar o observador. Agora
`prepare_gate` mantém um DmaWatch próprio por toda a preparação. Para candidatos
n=0,1,..., o predicado original continua sendo os primeiros 16 bits de
BLAKE2b(RXC/POW/v15 || seed || LE64(n)) iguais a zero. Consulta-se C(W) antes
do candidato 0, a cada 256 candidatos, depois do sucesso e antes/depois da MAC.

    tentativas entre checks <= 256
    aceitação(n) <=> hash(n)[0]=0 e hash(n)[1]=0
    falha de preparação => gate=0^256 e pow_nonce=0; lançar exceção

O limite 256 conta trabalho cooperativo, não milissegundos; não reduz a
dificuldade de 16 bits. A sequência de candidatos e os bytes de sucesso são os
mesmos. O check posterior à cópia impede que uma falha já observada seja
retornada como preparação bem-sucedida. `verify_gate` mantém observação própria
antes/depois de consultar a política, verificar PoW e calcular/comparar MAC.

`source/tests/cifra/gate_dma.cpp` usa Ed25519 e MAC reais e substitui apenas a
função PoW por um oráculo de teste que rejeita os primeiros 512 nonces e aceita
512, atravessando dois lotes completos. Injeta falha em cada observação,
verifica destruição dos observadores e limpeza do output de preparação,
inclusive falha ao criar o observador. É um teste de controle de fluxo com
valores sintéticos, não uma alteração do hash ou dificuldade na produção.
