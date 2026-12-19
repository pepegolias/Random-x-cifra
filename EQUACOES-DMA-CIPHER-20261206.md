# Proposta #38 — observação e publicação criptográfica

As funções criptográficas e seus parâmetros permanecem os mesmos:
320 rodadas Feistel, CTR de blocos de 1024 bytes, AES-256-GCM,
Argon2id com os custos já especificados e o contêiner RXCIFR15.
Esta alteração acrescenta estados de execução, sem mudar ciphertexts ou tags
quando todas as verificações são satisfeitas.

## Estado e recusa

Sejam \(S_i\) o estado intermediário, \(C_i\) a verificação autenticada do
monitor e \(R_i\) o estado persistente de revogação. Antes não havia \(C_i\)
no CTR/Feistel/AEAD após a última KDF. Agora:

\[
R_{i+1}=R_i\lor\neg C_i,\qquad
S_{i+1}=\begin{cases}F_i(S_i),&\neg R_{i+1}\\
\operatorname{Apagar}(S_i),\ \operatorname{Erro},&R_{i+1}.
\end{cases}
\]

Cipher::check_dma apaga e libera as duas shares de keys_, masks_ e
input_mask_ antes de propagar a falha. O objeto revogado permanece recusado.
Arrays e vetores temporários mantêm a limpeza CSPRNG seguida de zeros
do alocador existente durante o desenrolamento da pilha.

Cipher verifica a construção, grupos de até 32 rodadas de agendamento/
Feistel, entrada e saída de encrypt/decrypt/stream; ctr verifica cada
bloco e a saída, inclusive entrada vazia. A comparação criptográfica,
inversa Feistel e incremento de contador não foram modificados.

Chamadas concorrentes do mesmo Cipher são serializadas por mutex recursivo.
Quem espera observa com monitor independente, a cada espera de até 50 ms.
Uma falha marca revogação atômica; somente o detentor do mutex limpa shares,
evitando apagar memória em uso concorrente. O chamador que detecta falha
enquanto espera adquire o mutex antes de limpar e propagar a exceção; isso
cobre também o caso em que o dono já passou pelo último checkpoint.
O detentor verifica a revogação antes e depois de consultar seu monitor.
Isso não promete prazo físico
absoluto frente a suspensão da CPU ou syscall bloqueada.

## AEAD em blocos e publicação

Para \(B=65536\), particione AAD \(A=A_0\parallel\cdots\parallel A_m\)
e payload \(X=X_0\parallel\cdots\parallel X_n\), com \(|A_i|,|X_i|\le B\).
Todo AAD precede todo payload no mesmo contexto GCM:

\[
\operatorname{GCM}(K,N,A,X)=
\operatorname{Final}\bigl(\operatorname{Update}_{X_n}\cdots
\operatorname{Update}_{X_0}\operatorname{AAD}_{A_m}\cdots
\operatorname{AAD}_{A_0}\operatorname{Init}(K,N)\bigr).
\]

aead_seal e aead_open verificam antes da inicialização, antes de cada
bloco e antes/depois da finalização. Ciphertext/plaintext ficam em
armazenamento temporário protegido; tag de seal também fica temporária.
Publicação exige autenticação válida quando aplicável e a verificação final:

\[
\operatorname{Publicar}(Y)\iff \operatorname{SucessoCripto}\land C_{\rm final}.
\]

Uma falha deixa a saída/tag pré-existente do chamador intacta.
seal verifica o monitor da Operation antes de atribuir secret_target;
unlock verifica antes de trocar o plaintext do chamador pelo resultado.
Os segredos de entrada continuam pertencendo ao chamador.

Essas são propriedades cooperativas de software. Não demonstram exclusão
física DMA, limpeza de dispositivos/firmware nem conclusão da #38.R3.
Vetores independentes e injeção de falhas devem acompanhar esta formulação;
testes não constituem demonstração formal de segurança da cifra.
