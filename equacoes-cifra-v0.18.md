# RXCIFR18: derivação larga (sem R3)

Esta adenda é normativa para os novos arquivos da variante sem R3. Substitui
somente as partes de raiz, formação/partição da KDK e serialização indicadas
abaixo. Para a base reconciliada, consulte
[EQUACOES-RECONCILIACAO.md](EQUACOES-RECONCILIACAO.md),
[perfil de grafo](README-GRAFO-18.md) e as
[equações históricas v0.17](equacoes-cifra-v0.17.md). RXCIFR15/16/17 continuam
com as derivações e os layouts anteriores, sem migração automática.

## Notação

Concatenação é de bytes; H é BLAKE2b não chaveado com saída de 64 bytes.
Para papel d, índice i, nonce público r de 32 bytes e comprimento n do
contexto C, o primeiro bloco de 128 bytes é:

    P(d,i,r,n) =
      ASCII("RXC/WIDE") || byte(18) || byte(d) || byte(i) || zero[5]
      || r || LE64(n) || zero[72]

Defina, para X com exatamente 1280 bytes:

    h_i(d,X,r,C) = H(P(d,i,r,|C|) || X || C)
    Wide(d,X,r,C) = h_0 || h_1 || ... || h_19

O índice e o papel entram antes de todo o material secreto. Cada chamada
absorve o mesmo X completo em fragmentos XOR, mas com bloco inicial distinto;
não se compartilha um estado de 512 bits que resuma X antes de separar os
domínios. Não é HKDF, HMAC, BLAKE2X nem uma KDF padronizada.

## Fluxo

1. Para cada arquivo, o `seal` do CLI pede 64 bytes novos por HTTPS a
   `csprng.xyz/v1/api?length=64&format=base64` e exige exatamente 64 bytes
   após decodificar Base64: r_root são os primeiros 32, r_kdk os últimos 32.
   Se o pedido ou a validação falhar, o CLI aborta antes da reserva do IV
   e não grava ciphertext nem target. Não há fallback local para esses
   nonces. São públicos, não acrescentam entropia secreta e o `unlock`
   lê os valores autenticados no contêiner, sem consultar essa API.
   A biblioteca recebe os dois valores do chamador. A mudança não altera
   o salt, o desafio ChaCha20, a limpeza da RAM ou o formato do contêiner.
2. Seja L = `initial_state(K,s)` legado de 1280 bytes com a política, o pepper
   e o cabeçalho v18 vinculados. A raiz é
   `R = Wide(1,K,r_root,L)`. O cálculo de L permanece, incluindo BLAKE2b/H',
   os dois blocos iniciais e a compressão legada. Ele é contexto adicional,
   não substituto de K. Y é o resultado da permutação RandomX larga
   existente aplicada a R no contexto B. O alvo T não muda de construção.
3. U é o cabeçalho completo; `B = ASCII("RXC/BLOCK/v18") || U`.
   Use a permutação Argon2id existente para obter
   `P_K = ArgonWide_v16(Y,s,R || T || B)`, com 1280 bytes.
   Seja `s64 = H(ASCII("RXC/KDK/v18") || byte(0) || s)` e
   `a = ArgonBound64(P_K || B,s64)`: a chamada final usa o mesmo custo,
   perfil grafo, pepper e cabeçalho autenticado do contêiner. A KDK agora é
   `Wide(2,P_K,r_kdk,a)`. O resultado caro a continua necessário, mas não é
   o único caminho entre P_K e a KDK.
4. `DEK = Wide(3,KDK,r_kdk,B)` (1280 bytes),
   `K_MAC = h_0(4,KDK,r_kdk,B)[0:32]` e
   `K_ChaCha = h_0(5,KDK,r_kdk,B)[0:32]`. A KDK não passa pelo HMAC;
   o processo apaga seus fragmentos antes de aplicar a cifra de dados.
   Feistel/CTR, ChaCha20 e HMAC-SHA-512/256 externo mantêm seus papéis.
5. A abertura verifica a admissão, recupera s e os nonces armazenados e
   refaz a derivação. Confere alvo externo e tag antes de liberar plaintext
   e remover padding autenticado.

## Cabeçalho e compatibilidade

O formato é `RXCIFR18` com versão numérica LE32(18). U tem 2624 bytes.
Bytes 0–2519 preservam o layout anterior (magic/versão atualizados).
r_root ocupa 2520–2551, r_kdk 2552–2583, nonce do PoW 2584–2591,
MAC de admissão 2592–2623. A regra existente de excluir do PoW os últimos
40 bytes e do MAC de admissão os últimos 32 inclui os dois nonces em ambos.
O ciphertext começa no byte 2624 e a tag de 32 bytes vem em seguida.
O MAC final e o AD Argon2id vinculam U inteiro. Não renomeie magic/versão
para converter um arquivo. O WAV nativo e o pacote opaco aceitam transportar
RXCIFR18 sem substituir a derivação externa própria do WAV.

## Auditoria: compressões que permanecem

| Caminho | Estado |
|---|---|
| `cifra/primitives.cpp:initial_state` | BLAKE2b-512 sobre K e H0 de 64 bytes, seguido de H'. No v18, produz somente contexto para a raiz; o K completo entra em cada ramo. |
| `cifra/cifra.cpp:cipher_keys`, `src/split_crypto.cpp:Hmac` | No v15–17, as rotas Argon/H' produzem material largo de uma semente curta, e o HMAC precomprime uma KDK acima do bloco de 128 bytes para 64, conforme RFC 2104. No v18, P_K integral entra em cada ramo da KDK, e a KDK integral entra em cada ramo de partição. |
| `src/argon2id_hash.cpp:initial_digest`, `src/wide_state.cpp` | Pré-hash e H0 de 64 bytes persistem por chamada Argon2id; máscaras das rodadas ArgonWide v16 expandem 64 bytes. Os estados Feistel completos continuam entre rodadas (as máscaras não são o estado inteiro). O alvo também continua derivado de 64 bytes e expandido por H'. |
| `src/wide_state.cpp:randomx`, `src/randomx.cpp` | A VM ainda inicializa a partir de estados curtos, inclusive prehash Argon2id no cache. Cada máscara é produzida pela função RandomX existente e aplicada em Feistel sobre dois meios estados; não se substitui o estado de 1280 bytes por uma saída da VM. |
| `cifra/cifra.cpp:Cipher` | Máscaras de rodada continuam derivadas de subchaves de 16 bytes (cada uma parte de uma palavra de 4 bytes da DEK); a máscara de entrada ainda tem gargalo H' de 64 bytes. A DEK inteira também alimenta o conjunto das 320 subchaves. |
| `cifra/wav_envelope.cpp:Keys` | A camada de transporte WAV v2 ainda normaliza a chave externa por HMAC-BLAKE2b-512 e deriva suas próprias chaves de 32 bytes. Preservada para abrir os WAV anteriores. Isso é distinto da derivação do contêiner interno. |
| Autenticação e ChaCha20 externos | Chaves e tag de 256 bits; o MAC de admissão e o AES-KW do salt também têm chaves de 256 bits. |

Largura do vetor, entropia do segredo escolhido e segurança efetiva são
grandezas diferentes. Não se afirma injetividade, independência estatística
das saídas, 10240 bits de resistência, recuperação de entropia já descartada
ou aprovação criptográfica. A composição exige análise independente.

## Testes

`make -f Makefile.cifra wide-kdf-test dependency-test channel-formats-test`
executa vetores de referência, alterações em cada segmento das entradas,
separação de papéis, roundtrip de componentes e rejeição de alteração dos
nonces antes da derivação. Os testes de componentes não certificam o host.
`qualified-test` é o teste do caminho de produção com os controles reais.
