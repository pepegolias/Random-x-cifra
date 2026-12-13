# Proposta #18: extensão experimental de grafo

Novas cifragens usam RXCIFR17. RXCIFR15 e RXCIFR16 continuam usando
seus cálculos originais na leitura. Não há migração automática de
arquivos, fichas de IV, pacotes ML-KEM ou verificadores de custo.

O perfil v17 exige no mínimo quatro faixas físicas isoladas e
mantém os quatro passes, 1 GiB de matriz principal e 256 MiB de cache
já previstos. A extensão é aplicada ao Argon2id vinculado ao contexto
v17, inclusive à construção desse cache. A política de faixas
assinada e a topologia continuam sendo verificadas; não há redução
automática em máquinas pequenas.

No fim de cada passe, depois de todos os workers terminarem, o
coordenador aplica uma máscara BLAKE2b-long derivada da cauda de cada
faixa à cabeça da faixa seguinte. A entrada inclui domínio, número
do passe, faixa de origem, faixa de destino e todos os 1024 bytes da
cauda em little endian. As origens e destinos não se sobrepõem.
O estado final do KDF v17 incorpora também a cabeça de cada faixa,
para que a última mistura participe da saída.

Os últimos 64 bits de cada bloco incorporam uma soma ponderada de
palavras de seus dois ancestrais. Isso cria uma dependência adicional;
não é um MAC e não substitui a verificação de integridade, o cálculo
duplo e a autenticação do arquivo.

Esta é uma alteração experimental, não uma variante padronizada do
Argon2id. Os testes comparam o preenchimento SIMD à referência escalar
e a mistura com um vetor produzido em Python. Eles não demonstram
resistência a trade-offs tempo–memória. Falta validar o KDF inteiro e
o cache com a configuração de hardware real.
