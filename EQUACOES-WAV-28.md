# Proposta #28: especificação matemática do envelope WAV v2

Corresponde a `cifra/wav_envelope.cpp` e ao caminho `seal --cover-wav` /
`unlock` do PR #1. Não se aplica ao protótipo Python v1 nem ao ramo
histórico de padding explícito.

## 1. Domínio e capacidade

A capa C é um RIFF/WAVE PCM canônico de até 64 MiB, mono ou estéreo,
com cabeçalho de 44 bytes e amostras de 16 bits. Para o índice de amostra
i (a partir de data), sejam c(i) o canal, v_i seu padrão de 16 bits
interpretado sem sinal e q(i) = floor(v_i / 2). O uso sem sinal
define grupos, mas não muda a interpretação das amplitudes PCM.

Considere os blocos completos de 512 bytes com deslocamentos 512, 1024,
etc. Ignore o primeiro bloco do arquivo e a parte final incompleta.
Em cada bloco e classe (c,q), emparelhe ocorrências sucessivas de duas
em duas, sem reutilizá-las. Um par é elegível quando as paridades
são opostas. Enumere os pares na ordem em que chega a segunda amostra.
Seja n_b a contagem de pares elegíveis no bloco de deslocamento b.

Um frame de L bytes cabe se `8L ≤ ∑_b n_b`. Cada bloco oferece no
máximo 128 bits. Para RXCIFR15 com N bytes, `L = N + 48`. O código
também exige `2560+48 ≤ N ≤ 64 MiB` e rejeita um comprimento superior
ao limite bruto da capa antes de alocar o corpo.

## 2. Chaves, ordem e frame

C₀ é o WAV com cabeçalho intacto e paridade zerada em todas as amostras,
inclusive as que não são usadas. Para D = ASCII("RXC/WAV/v2"), sem NUL:

```text
F       = BLAKE2b-256(D || C₀)
P       = HMAC-BLAKE2b-512(K_principal, target)
R       = Argon2id_v1.3(password=BLAKE2b-512(P), salt=F,
                      native_secret=pepper, native_AD=D,
                      m=1048576 KiB, t=4, p=1, output=64 bytes)
K_order = HKDF-Expand-BLAKE2b-512(R, D || "/order", 32)
K_head  = HKDF-Expand-BLAKE2b-512(R, D || "/header", 32)
K_body  = HKDF-Expand-BLAKE2b-512(R, D || "/body", 32)
```

O motor Argon2id do projeto aplica internamente o prehash indicado.
Para cada bloco com n_b > 0, `seed = HMAC-BLAKE2b-512(K_order, LE64(b))`
e `u = intLE(seed[0:8]) mod n_b`. Comece com
`d = max(1, intLE(seed[8:16]) mod n_b)` e incremente até `gcd(d,n_b)=1`.
Visite os pares de índice `(u+kd) mod n_b`, para `0 ≤ k < n_b`. Isso
percorre cada par uma vez. Os blocos são visitados em ordem crescente.

Se X é a serialização RXCIFR15 e n é um nonce aleatório de 12 bytes:

```text
A      = D || F
H, T_H = AES-256-GCM-Seal(K_head, n, LE32(|X|), A)
Y, T_Y = AES-256-GCM-Seal(K_body, n, X, A || H || T_H)
frame  = n || H || T_H || Y || T_Y
```

Cada tag tem 16 bytes. Os bits do frame são lidos da esquerda para a
direita, do bit mais ao menos significativo de cada byte. Para escrever
m, mantenha o par se a paridade da primeira amostra é m; caso contrário,
troque os bits baixos das duas. Como só diferem nesse bit, o efeito é a
troca integral dos dois valores.

## 3. Recuperação e invariantes

1. A troca não muda canal, posição, q, elegibilidade nem C₀. Assim os
   mesmos pares são visitados na mesma ordem sem precisar da capa original.
2. Cada par é disjunto e, depois de escrito, sua primeira paridade é m.
   Recolher essas paridades reproduz cada bit do frame.
3. Valida-se a tag de H antes de aceitar o comprimento, a tag de Y antes
   de entregar X e a autenticação interna RXCIFR15 antes de publicar texto.
4. Para cada valor de byte a e bloco alinhado B, a contagem
   `h_B(a) = ∑_{i∈B} 1[C_i=a]` é igual antes e depois, pois só se
   permutam valores dentro de B. Logo a entropia empírica
   `−∑_{a:h>0}(h_B(a)/|B|) log₂(h_B(a)/|B|)` e o qui-quadrado
   `∑_a(h_B(a)−e_a)²/e_a`, contra as mesmas contagens esperadas
   positivas e_a, permanecem iguais. Para janelas deslocadas ou métricas
   sensíveis à ordem, não se afirma esse invariante.

A amplitude de cada amostra alterada varia uma unidade. Isso não
demonstra indistinguibilidade, ausência de canais laterais, resistência
à recodificação nem recuperação do áudio original byte a byte.
