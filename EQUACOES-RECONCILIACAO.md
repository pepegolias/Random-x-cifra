# Adenda matemática do ramo reconciliado

Derivada do código do commit d93b4fc4. Não descreve a main nem substitui
os requisitos de implantação. Os contratos abaixo formalizam extensões
já presentes neste ramo; não são provas de segurança ou conclusão de
propostas parciais.

## Salt v3 vigente (#04, #13, #20, #31 e #39)

Em cifra/salt.cpp, k é o modo (0 nativo, 1 VM) e G é o identificador
de geração de 16 bytes (zeros no caminho nativo). Sejam I a entrada de
1280 bytes, O os 64 bytes do kernel, C os 32 bytes da CPU e t₀,t₁ as
amostras TSC, com t₁>t₀. Revalide modo e geração nos pontos de aquisição.
Nesta revisão, k=1 **exige** seed assinada, não uma fonte opcional.
O desafio é:

```text
challenge = BLAKE2b-256(Z("RXC/SALT/VM-CHALLENGE/v1")
                         || G || O || C || LE64(t₀) || LE64(t₁)).
```

Aqui Z(s) = ASCII(s)||0x00; sem Z, rótulos ASCII não levam NUL.
O protocolo Ed25519 de seed autentica resposta sobre magic||G||challenge||seed.
A assinatura não mede entropia. Para os dois pares de relógios, codifique
cada timespec como LE64(segundos mod 2^64)||LE32(nanos); cada par de 24
bytes concatena REALTIME_COARSE e MONOTONIC_RAW nessa ordem. Nanos fora de
[0,10^9) ou segundos RAW negativos provocam recusa.

```text
M = Z("RXC/SALT/file/v3" ou "RXC/SALT/storage/v3") || U8(k) || G
    || I || O || Z("RXC/SALT/CPU-SAMPLE/v1") || C || LE64(t₀) || LE64(t₁)
    || [Z("RXC/SALT/HOST-ED25519/v1") || seed[32], se k=1]
    || LE32(day) || LE32(group) || LE32(user) || LE32(sequence)
    || Z("RXC/TPM-NV/v1") || Name[34] || BE64(counter)
    || [Z("RXC/SALT/TIME-GUARD/v1") || delay[256], se houver pepper]
    || Z("RXC/SALT/CLOCK-SAMPLES/v1") || clock_before || clock_after.
S₀ = concat_{i=0}^{19} BLAKE2b-512(M || LE32(i)).
```

O primeiro par de relógio precede O; o segundo sucede o TPM/barreira.
A variante sem pepper não acrescenta delay e usa o contador legado.
A operação com credenciais usa o contador protegido e a barreira abaixo.
Não se altera a leitura de um salt já encapsulado.

`cifra/salt_health.cpp` mede 32 deltas δⱼ não negativos no relógio RAW,
cada qual em torno de um `sched_yield`. Condicionamento final:

```text
S = concat_{i=0}^{19} BLAKE2b-512_keyed(
      key = Z("RXC/SALT/CONDITIONER/v20"),
      message = S₀ || LE64(δ₀) || ... || LE64(δ₃₁) || LE32(i)).
```

O monitor processual recusa repetição de blocos brutos de 16 bytes
dentro de uma fonte ou coincidência com o último bloco daquela fonte
no ciclo anterior. Sobre S, a aceitação exige entre 4.800 e 5.440
uns e corridas (inclusive), nenhuma corrida de comprimento ≥40, e
`∑_{b=0}^{15}(contagem_nibble[b]−160)² ≤ 67·160`. Se houver salt
anterior, exige ainda distância Hamming estritamente entre 4953 e 5287.
Uma rejeição do monitor limpa a referência anterior e trava o monitor;
uma falha de leitura de clock aborta a operação. Os deltas suplementares
não certificam entropia, independência entre fontes ou atualidade de VM.

## Admissão temporal (#31)

Em `cifra/time_guard.cpp`, após a reserva durável da época TPM:
`seed = SHA256(Z("RXC/TIME-GUARD/1") || Z(operacao) || Name ||
LE64(counter) || random[32])`. Com N igual ao módulo RSA do código,
x=intBE(seed), g=x² mod N. Exija x∉{0,1}, gcd(x,N)=1 e g≠1. Para
T=2²⁰, `y = g^(2^T) mod N` e delay=BE2048(y).
O desafio primo ℓ é o primeiro candidato primo para tentativas 0..4095
obtido dos 16 bytes iniciais de SHA-256 de
`Z("RXC/TIME-GUARD/WESOLOWSKI/1") || seed || delay ||
LE32(T) || LE32(tentativa)`, com bits alto e baixo forçados a 1.
`π=g^floor(2^T/ℓ) mod N`; aceite se
`π^ℓ·g^(2^T mod ℓ) mod N = y`. Isso não mede segundos físicos.

Em `cifra/roughtime.cpp`, cada intervalo autenticado [l,u] é ampliado
para [l,u+floor(Δns/10⁹)+2] sob 0≤Δns≤30·10⁹ e limite UTC.
A interseção é [max(l_i),min(u_i)] e só é aceita se o primeiro valor
for estritamente menor que o segundo. `current` aplica outra ampliação
desde a última leitura RAW associada ao resultado. Relógio civil local
não é substituto do acordo autenticado.

## Renovação autenticada da sessão (#10)

Em `cifra/session_ratchet.cpp`, defina
`ctx(label,id,d,h,s)=ASCII(label)||id[32]||U8(d)||BE32(h)||BE64(s)`
e `L(B,label)=B||0x00||ASCII(label)`. A base B usa o rótulo
`RXC/SESSION/AUTH-REFRESH/X25519-ED25519-HKDF-SHA512/v1` e acrescenta
as identidades públicas Ed25519 do iniciador e do respondente nessa ordem.
Com públicas efêmeras X25519 X_i e X_r:

```text
oferta = X_i || Sign_i(L(B || X_i, "initiator-offer"))
resp96 = X_r || Sign_r(L(B || oferta || X_r, "responder-answer"))
T      = B || oferta || resp96
PRK    = HMAC-SHA512(key=SHA512(T), message=X25519(priv_local,pub_remota))
E(l)   = HMAC-SHA512(PRK, 0x00 || ASCII(l) || 0x01)
resp   = resp96 || MSB32bytes(E("responder-answer-proof"))
conf   = MSB32bytes(E("initiator-confirmation"))
ack    = MSB32bytes(E("responder-acknowledgement"))
```

O segredo compartilhado nulo é rejeitado. Antes de aceitar a fase
seguinte, valide assinatura/prova esperada e papel. A saída E com rótulo
`argon2-fresh-root-input` entra como segredo nativo de Argon2id na
derivação de raiz fresca (senha vazia com prehash interno, salt
`ctx("RXC/SESSION/ARGON2ID/v1",id,0,0,s)`, 1 GiB, t=4, p=4, saída 64).
Para raiz atual K e raiz fresca F:
`K' = HMAC-SHA512(F, HMAC-SHA512(K, ctx("RXC/SESSION/REFRESH/v1",id,d,h,s)))`.
Na recepção, instale K' depois de validar conf, antes de enviar ack.
No envio, só instale ao validar ack. A sequência s não volta a zero;
apenas o contador desde a última renovação é reiniciado.

## Recibo da autoridade SNP (#25)

Em `cifra/snp_attestation.cpp`, H tem 72 bytes:
`ASCII("RXCSNR01") || nonce_guest[32] || SHA256(binário)[32]`.
Com nonce_sv de 32 bytes, REPORT_DATA deve igualar `SHA512(H||nonce_sv)`.
Para W=H||laudo[1184], a mensagem do recibo Ed25519 é
`Z("RXC-SNP remote approval v1") || nonce_sv || W`. A autoridade valida
separadamente identidade, política, laudo e tempo autenticado; o
convidado verifica a assinatura do recibo e aplica seu próprio gate
antes de abrir credenciais. Igualdade do transcrito não prova a
integridade do guest, do hipervisor, do transporte ou do hardware.
