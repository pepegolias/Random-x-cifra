# RXCIFR19: expansão SubBytes na função de rodada (sem R3)

Para cada rodada i, sejam L e R as metades de 512 bytes, M_i a máscara
de 1.024 bytes já derivada e S a S-box de bytes SubBytes do AES (FIPS 197).
S é aplicada independentemente a cada byte, sem trocar posições:

```text
X       = R || (S(R[0]), S(R[1]), …, S(R[511]))
U       = X XOR M_i
G       = P1024(U) XOR U
F_i(R)  = G[0:512] XOR G[512:1024]
(L',R') = (R, L XOR F_i(R))
```

P1024 continua sendo a permutação de 1.024 bytes baseada em BlaMka.
A inversa da rodada é `(L,R) = (R' XOR F_i(L'), L')`: não inverte S nem
a redução de G. O CTR continua gerando o mesmo fluxo no sentido direto
ao cifrar ou abrir. A expansão é determinística e não cria entropia.
Isto usa somente SubBytes, não uma cifra AES adicional.

A escrita usa magic `RXCIFR19` e versão numérica `LE32(19)`. O layout
de 2.624 bytes, os dois nonces públicos e a construção de derivação
larga seguem [v0.18](equacoes-cifra-v0.18.md). Onde o formato entra como
contexto (inclusive o domínio `RXC/BLOCK/v19`), usa-se a versão 19.
O leitor escolhe a expansão a partir da versão autenticada. Para
RXCIFR15–18, mantém-se `X = R || 0^512` (512 bytes zerados), sem
alterar os caminhos de derivação ou validação das versões anteriores.
