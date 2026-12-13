# Proposta #23: limpeza de registradores vetoriais

No engine AVX2 do Argon2id, cada bloco limpa os registradores
YMM com VZEROALL. Quando CPU e sistema operacional habilitam
AVX-512F, a limpeza também zera explicitamente ZMM0–31 e K0–7.
A seleção é feita em tempo de execução: o binário não executa
essas instruções de 512 bits numa CPU sem suporte habilitado.

A saída de uma fatia limpa em sucesso e em cancelamento
cooperativo. No encerramento verificável, FXSAVE examina os
16 XMM legados e limpa toda a imagem auxiliar de 512 bytes
antes de retornar. O coordenador também limpa no encerramento
do KDF standalone. A verificação de XMM na saída não observa
o XSTATE do kernel e não prova como o SO troca o contexto;
os testes de YMM, ZMM e K são sondagens nativas separadas.

A limpeza não cobre encerramento por SIGKILL ou perda de energia.
O perfil continua exigindo AVX2, o mascaramento nativo e as
políticas de host já existentes. Não há fallback escalar que
desative essas camadas. O formato de arquivo e a saída
criptográfica permanecem iguais.
