# RandomX-Cifra v0.17: equações da versão 15

Para novos arquivos sem R3, veja [a adenda RXCIFR18](equacoes-cifra-v0.18.md).

Na ponta reconciliada, a [adenda de reconciliação](EQUACOES-RECONCILIACAO.md)
prevalece sobre as descrições anteriores para o salt v3, a renovação
em duas pontas, a barreira temporal e o recibo SNP.

Implementação correspondente: **RandomX-Cifra 13.0.0-candidate**.  
Contêiner: **RXCIFR15**.

Esta especificação substitui as equações v0.11 para arquivos novos. RXCIFR01 a
RXCIFR10 não são convertidos pela troca do magic; devem ser recuperados pela
versão correspondente e cifrados novamente.

A construção é experimental e própria. Ela usa componentes descritos nas RFCs,
mas não é Argon2id puro, GCM, HKDF padrão com SHA-256, nem a implementação
completa da RFC 2627.

## 1. Convenções e tamanhos

Todas as concatenações são de bytes, indicadas por \(\parallel\).

| Símbolo | Tamanho |
| --- | ---: |
| \(K\), chave externa secreta | 1280 bytes |
| \(s\), salt transitório novo por arquivo | 1280 bytes |
| \(K^\star,Y,T,P_K,KDK,DEK\) | 1280 bytes |
| \(I_d,I_{d,g},I_{d,g,u},V_q\) | 1024 bytes |
| bloco de dados | 1024 bytes |
| metade de bloco | 512 bytes |
| \(RK_i\) | 16 bytes |
| \(Q_i,N,S_j\) | 1024 bytes |
| \(K_{MAC}\), tag | 32 bytes |
| cabeçalho \(U\) | 2560 bytes |
| pepper externo \(\pi\) | 32 bytes |
| política canônica \(H\), assinatura Ed25519 \(\sigma\) | 64 bytes cada |
| MAC de pré-validação \(\gamma\) | 32 bytes |
| época \(e\), nonce PoW \(n\) | 8 bytes cada |

LE32, LE64 e BE32 codificam inteiros sem sinal. BE8192(x) é a codificação
big-endian de \(x\bmod2^{8192}\) em 1024 bytes. Os domínios são ASCII sem
byte NUL.

### 1.1. Obtenção das entradas preservada da CLI 10.1

Seja \(F\) a sequência exata de bytes do arquivo escolhido pelo usuário,
com \(1\leq |F|\leq1280\). Defina, para \(1\leq n\leq1280\):

\[
R_{API}(n)=\operatorname{Base64Decode}(\mathrm{Data}
\text{ de GET HTTPS https://csprng.xyz/v1/api?length=}n
\text{\&format=base64}).
\]

Essa notação só está definida quando a conexão TLS é validada, o HTTP e o
campo JSON Status são 200 e a saída decodificada tem exatamente n bytes.
Os bytes são recebidos do serviço; nenhuma KDF/expansão substitui a resposta.
Por convenção, \(R_{API}(0)=\varepsilon\) sem requisição. Então:

\[
\boxed{K=F\parallel R_{API}(1280-|F|),\qquad |K|=1280.}
\]
\[
\boxed{I_d=R_{API}(1024),\qquad s=R_{API}(1280).}
\]

O sufixo de K é parte persistente do segredo final, não padding removível.
`keygen --in ... --out ...` grava K inteiro em um arquivo binário externo.
Não há normalização de texto, campo com o tamanho de F ou sufixo armazenado
separadamente. Uma entrada com 1280 bytes dispensa complemento. Apenas o
comprimento solicitado é enviado; F nunca integra a requisição.

`ivgen` obtém a raiz diária I_d; os IVs de grupo/usuário continuam sendo as
derivações da seção 7. `saltgen` obtém s para uso posterior; sem `--salt`,
`seal` obtém um s novo diretamente. Importar um arquivo externo não comprova
que ele veio do serviço. Falhas da API abortam, sem substituição por um RNG local.

O serviço conhece o sufixo que retorna, portanto não se presume entropia
secreta desse sufixo perante ele. Máscaras de memória e apagamento continuam
com o CSPRNG local. Depois da obtenção das entradas, todas as equações abaixo
continuam locais. Os domínios da integração agora usam `/v15`.

O pepper \(\pi\) é um segredo independente e estático de 32 bytes, gerado por
CSPRNG e guardado pelo operador em cofre separado. A CLI recebe-o somente por
pipe/socket para provisionar o keyring do kernel; não grava seu conteúdo em
arquivo nem o busca em variável de ambiente. O keyring não é um HSM e é volátil.
Após reboot, é necessário reprovisionar o mesmo pepper e a política vigente.

Defina o segredo nativo, com separação inequívoca da chave de MAC opcional:

\[
Q_\pi(Q)=\pi\parallel LE32(|Q|)\parallel Q.
\]

A chamada Argon2id usada pela integração é:

\[
A_\ell(d,X;Q)=\operatorname{Argon2id}_{v=0x13}
(\mathrm{pwd}=H^{64}(X),\mathrm{salt}=\mathrm{ASCII}(d),
m=1048576\ {\rm KiB},t=4,p=p_U,\tau=\ell,
\mathrm{secret}=Q_\pi(Q),\mathrm{ad}=U).
\]

Quando \(Q\) não aparece, ele é vazio. As chamadas \(A_\ell\) usam os custos
fixos acima; o cache RandomX de 256 MiB pode coexistir com elas.
Na derivação pública da árvore de IVs, antes de existir um arquivo, usa-se
\(A^0_\ell\): m=1048576 KiB, t=4 e p=4 fixo, com segredo e AD vazios. Essa exceção não abre
arquivos nem deriva chaves de dados. Primitivas de baixo nível não são APIs de
recuperação; `seal` e `unlock` exigem `Access` obtido do keyring.

O desafio automático tem 32 bytes do CSPRNG local. Quando `--block` é usado,
o desafio é A^0_32("RXC/CHALLENGE/v15", bytes do arquivo local); essa
pré-derivação pública também precede a existência do cabeçalho.

## 2. H, H' e a compressão de 1024 bytes

\(H^n(X)\) é BLAKE2b com saída de \(n\) bytes, para \(1\le n\le64\).
A expansão \(H'^n\) é a da RFC 9106, seção 3.3:

\[
H'^n(X)=
\begin{cases}
H^n(LE32(n)\parallel X), & n\le64,\\
V_1[0:32]\parallel\cdots\parallel V_r[0:32]\parallel V_{r+1},
& n>64,
\end{cases}
\]

onde

\[
r=\lceil n/32\rceil-2,\quad
V_1=H^{64}(LE32(n)\parallel X),\quad
V_j=H^{64}(V_{j-1})\ (2\le j\le r),
\]
\[
V_{r+1}=H^{n-32r}(V_r).
\]

BlaMka em palavras de 64 bits é:

\[
BM(a,b)=a+b+2(a\bmod2^{32})(b\bmod2^{32})\pmod{2^{64}}.
\]

A função \(GB(a,b,c,d)\) executa:

\[
\begin{aligned}
a&\leftarrow BM(a,b),& d&\leftarrow ROTR_{64}(d\oplus a,32),\\
c&\leftarrow BM(c,d),& b&\leftarrow ROTR_{64}(b\oplus c,24),\\
a&\leftarrow BM(a,b),& d&\leftarrow ROTR_{64}(d\oplus a,16),\\
c&\leftarrow BM(c,d),& b&\leftarrow ROTR_{64}(b\oplus c,63).
\end{aligned}
\]

\(P_{1024}\) é a permutação da RFC 9106, seção 3.5: decodifica as 128
palavras little-endian, aplica \(GB\) às oito linhas de 16 palavras e depois
às oito colunas de 16 palavras. Para \(X,Y\in\{0,1\}^{8192}\),

\[
R=X\oplus Y,\qquad
\boxed{G(X,Y)=P_{1024}(R)\oplus R.}
\]

## 3. Inicialização: K, salt e BLAKE2b

“K + S” nesta cifra significa os campos concatenados abaixo. Não é soma
aritmética nem \(K\oplus s\).

Seja \(d_0=\mathrm{ASCII}(\text{RXC/ROOT/v15})\). A serialização inicial segue
os campos de \(H_0\) do Argon2, com \(H^{64}(K)\) no campo password, \(s\) no campo
salt, \(Q_\pi(\varepsilon)\) no campo secret e \(d_0\parallel U\) no campo AD:

\[
\begin{aligned}
H_0=H^{64}(&LE32(p_U)\parallel LE32(1280)\parallel LE32(1048576)
\parallel LE32(4)\parallel LE32(0x13)\parallel LE32(2)\\
&\parallel LE32(64)\parallel H^{64}(K)
\parallel LE32(1280)\parallel s
\parallel LE32(36)\parallel\pi\parallel LE32(0)
\parallel LE32(|d_0|+|U|)\parallel d_0\parallel U).
\end{aligned}
\]

A inicialização não executa a matriz de memória Argon2id. Ela gera dois
blocos RFC e preserva os dois XORs exigidos:

\[
X_0=H'^{1024}(H_0\parallel LE32(0)\parallel LE32(0)),
\]
\[
X_1=H'^{1024}(H_0\parallel LE32(1)\parallel LE32(0)),
\]
\[
R_0=X_0\oplus X_1,\qquad C_0=P_{1024}(R_0)\oplus R_0,
\]
\[
\boxed{K^\star=H'^{1280}(C_0).}
\]

## 4. Contexto, RandomX e target

O cabeçalho público autenticado \(U\) é:

\[
\begin{aligned}
U_0={}&\texttt{RXCIFR15}\parallel LE32(15)\parallel LE32(1048576)
\parallel LE32(4)\parallel LE32(p_U)\parallel LE64(|P|)\\
&\parallel W_s\parallel challenge\parallel LE32(D)\parallel LE32(g)
\parallel LE32(u)\parallel LE32(q)\parallel V_q.
\end{aligned}
\]

\(U_0\) tem 2392 bytes. A política assinada é:

\[
\begin{aligned}
H={}&\mathrm{ASCII}(\text{RXCPOL15})\parallel LE64(e)\\
 &\parallel LE32(15)\parallel LE32(5)\parallel LE32(0x13)\\
 &\parallel LE32(1048576)\parallel LE32(4)\parallel LE32(p_U)\\
 &\parallel LE32(262144)\parallel LE32(4)\parallel LE32(p_U)\\
 &\parallel LE32(16)\parallel LE32(1024)\parallel LE32(0),\\
\sigma={}&\operatorname{Ed25519.Sign}(sk_A,H).
\end{aligned}
\]

Os campos são schema, suite, versão Argon2, custos da KDF, custos do cache,
dificuldade PoW, bloco e reservado zero. A chave pública \(pk_A\) e o piso
\(e_{min}\) vêm do keyring externo, nunca do próprio envelope.

\[
h=H^{64}(U_0\parallel H\parallel\sigma),\quad
w_n=H^{32}(\mathrm{ASCII}(\text{RXC/POW/v15})\parallel h\parallel LE64(n)).
\]

A criação procura o primeiro \(n\ge0\) com os dois primeiros bytes de \(w_n\)
iguais a zero. A recuperação apenas verifica esses 16 bits, sem executar a busca.

\[
U_1=U_0\parallel H\parallel\sigma\parallel LE64(n),
\]
\[
\gamma=MSB_{32}(\operatorname{HMAC}_{B2b}(\pi,
\mathrm{ASCII}(\text{RXC/GATE/v15})\parallel U_1)),\qquad
\boxed{U=U_1\parallel\gamma.}
\]

Para o HMAC com pepper de 32 bytes, a normalização é
\(K_0=\pi\parallel0^{768}\), completando o bloco de 128 bytes com zeros conforme
HMAC. Isso não modifica o preenchimento aleatório da chave externa K.

Antes de reservar a matriz Argon2, o leitor exige formato canônico, parâmetros
exatos, assinatura válida com \(pk_A\), \(e\ge e_{min}\), PoW válido e comparação
const-time de \(\gamma\). `policy-advance` só eleva o piso com política assinada.
Assim, autenticar o cabeçalho antes da KDF não depende de já ter derivado a DEK.
O PoW é reutilizável: não representa desafio fresco por tentativa nem impede replay.

Portanto \(|U|=2560\), e

\[
B=\mathrm{ASCII}(\text{RXC/BLOCK/v15})\parallel U.
\]

Defina \(W_R\) como uma Feistel de quatro rodadas sobre um estado de 1280
bytes, com metades de 640 bytes. Na rodada \(i\), a máscara é a saída de 640
bytes da VM RandomX modificada, usando a metade direita inteira como cache key
e a entrada:

\[
b_i=\mathrm{ASCII}(\text{RXC/WIDE-RX/v15})
\parallel LE32(i)\parallel LE64(|B|)\parallel B.
\]

A rodada é \((L,R)\mapsto(R,L\oplus F_i(R))\). Assim:

\[
Y=W_R(K^\star;B),
\]
\[
\boxed{T=A_{1280}(\text{RXC/TARGET/v15},Y\parallel B).}
\]

Durante unlock, o programa recalcula \(T\) e o compara integralmente ao target
externo antes de tentar recuperar plaintext. \(T\) não é um segundo fator
independente: quem possui \(K\), \(U\) e acesso ao mesmo pepper pode recalculá-lo.

As chamadas Argon2id do núcleo RandomX, inclusive o cache, recebem o mesmo
\(Q_\pi(\varepsilon)\) e \(U\) em K/X nativos. O cache conserva 262144 KiB,
quatro passagens e p_U vias, salt `RandomX` seguido de byte `03`, e outlen inicial
zero como construção de memória. O gerador superscalar usa páginas de 65536
bytes: \(D_i=A_{65536}(\text{RXC/RNG/v4},S_i)\),
\(S_{i+1}=D_i[65472:65536]\). Os domínios internos `/v4` permanecem intencionais;
seed, sete encadeamentos e finalização usam `RXC/INPUT/v4`, `RXC/CHAIN/v4` e
`RXC/FINAL/v4`, com o novo contexto nativo. A finalização da VM produz 640
bytes diretamente para a máscara de cada rodada wide. AES, VM e scratchpad
continuam presentes.

## 5. KDK Argon2id e separação das chaves

Defina \(W_A\) como a mesma Feistel de quatro rodadas de 1280 bytes, cuja
função de rodada é:

\[
F_i(R)=A_{640}(d,\ LE32(i)\parallel LE64(|c|)\parallel c\parallel R).
\]

Para

\[
c=K^\star\parallel T\parallel B,
\]

temos:

\[
P_K=W_A(Y;\text{RXC/WIDE-KDK/v15},c),
\]
\[
\boxed{KDK=A_{1280}(\text{RXC/KDK/v15},P_K\parallel B).}
\]

Essa é a única etapa que produz a KDK. A DEK não entra em Argon2id.

### HKDF-Expand com HMAC-BLAKE2b-512

A expansão segue a recorrência da RFC 5869, seção 2.3, usando HMAC-BLAKE2b-512.
O hash tem saída de 64 bytes e bloco de 128 bytes. Como \(|KDK|=1280>128\),

\[
K_0=H^{64}(KDK)\parallel 0^{512}.
\]

Para qualquer mensagem \(m\),

\[
\operatorname{HMAC}_{B2b}(KDK,m)=
H^{64}\bigl((K_0\oplus\texttt{5c}^{128})
\parallel H^{64}((K_0\oplus\texttt{36}^{128})\parallel m)\bigr).
\]

Para um domínio \(d\), a informação é

\[
info(d)=\mathrm{ASCII}(d)\parallel LE64(|B|)\parallel B.
\]

Com \(V_0=\varnothing\), para \(i=1,\ldots,\lceil L/64\rceil\):

\[
V_i=\operatorname{HMAC}_{B2b}(KDK,V_{i-1}\parallel info(d)\parallel byte(i)).
\]

\[
\operatorname{HKDFExpand}(KDK,info(d),L)
=MSB_L(V_1\parallel V_2\parallel\cdots).
\]

O programa limita \(L\le255\cdot64=16320\). Não há HKDF-Extract adicional:
KDK já é uma saída Argon2id usada como PRK.

\[
\boxed{DEK=\operatorname{HKDFExpand}(KDK,info(\text{RXC/DEK/v15}),1280)}
\]
\[
\boxed{K_{MAC}=\operatorname{HKDFExpand}(KDK,info(\text{RXC/AUTHKEY/v15}),32).}
\]

Depois de gerar DEK e \(K_{MAC}\), ambas as partes da KDK são sobrescritas com
bytes de CSPRNG e depois com zeros. A DEK é apagada depois de formar o schedule
e as máscaras da cifra.

## 6. Schedule e Feistel de dados

Particione DEK em palavras de quatro bytes:

\[
DEK=W_0\parallel W_1\parallel\cdots\parallel W_{319}.
\]

Para um word \(x=[a_0,a_1,a_2,a_3]\),

\[
RotWord(x)=[a_1,a_2,a_3,a_0].
\]

SubWord aplica a S-box AES a cada byte. Com \(u=x^{-1}\) em \(GF(2^8)\), usando
\(u=0\) para \(x=0\),

\[
S_{AES}(x)=u\oplus ROTL_8(u,1)\oplus ROTL_8(u,2)\oplus
ROTL_8(u,3)\oplus ROTL_8(u,4)\oplus\texttt{63}.
\]

\[
Rcon(n)=[rc_n,00,00,00],\quad rc_1=\texttt{01},\quad
rc_{n+1}=xtime(rc_n),
\]
\[
G_n(x)=SubWord(RotWord(x))\oplus Rcon(n)\oplus BE32(n).
\]

Para \(i=0,\ldots,319\):

\[
\begin{aligned}
X_{i,0}&=G_{4i+1}(W_i),\\
X_{i,1}&=X_{i,0}\oplus G_{4i+2}(X_{i,0}),\\
X_{i,2}&=X_{i,1}\oplus G_{4i+3}(X_{i,1}),\\
X_{i,3}&=X_{i,2}\oplus G_{4i+4}(X_{i,2}),\\
RK_i&=X_{i,0}\parallel X_{i,1}\parallel X_{i,2}\parallel X_{i,3}.
\end{aligned}
\]

\[
Q_i=H'^{1024}(\mathrm{ASCII}(\text{RXC/ROUND/v15})\parallel LE32(i)\parallel RK_i).
\]

Para metade \(r\) de 512 bytes:

\[
D_i=G(r\parallel0^{4096},Q_i),\qquad
F_i(r)=D_i[0:512]\oplus D_i[512:1024].
\]

Para bloco de dados \(X=L_0\parallel R_0\) de 1024 bytes:

\[
(L_{i+1},R_{i+1})=(R_i,L_i\oplus F_i(R_i)),
\quad i=0,\ldots,319,
\]
\[
E_{DEK}(X)=L_{320}\parallel R_{320}.
\]

A inversa é executada de \(i=319\) até 0:

\[
\Phi_i^{-1}(L',R')=(R'\oplus F_i(L'),L').
\]

## 7. Árvore de IVs e contador

Há exatamente três níveis lógicos, conforme a topologia da RFC 2627:

\[
I_d\longrightarrow I_{d,g}\longrightarrow I_{d,g,u}.
\]

Para data decimal \(D=\texttt{YYYYMMDD}\), grupo \(g\) e usuário \(u\),

\[
I_{d,g}=A^0_{1024}(\text{RXC/IVGROUP/v15},
I_d\parallel LE32(D)\parallel LE32(g)),
\]
\[
I_{d,g,u}=A^0_{1024}(\text{RXC/IVUSER/v15},
I_{d,g}\parallel LE32(D)\parallel LE32(g)\parallel LE32(u)).
\]

O diário reserva \(q\) antes de criptografar, começando em zero. O IV efetivo é

\[
\boxed{V_q=I_{d,g,u}\oplus(0^{8160}\parallel BE32(q)),\quad 0\le q<2^{32}.}
\]

\(q\) identifica uma operação e não cria um quarto nível. A ficha individual
contém somente RXIV0015, \(D,g,u,I_{d,g,u}\). O envelope contém \(V_q\),
não a raiz diária nem o IV de grupo.


### 7.1. Reserva observada e cancelamento DMA (#38, 06/12/2026)

A fórmula de $V_q$, a largura de $q$, os formatos e os custos criptográficos
permanecem os definidos acima. A alteração é no protocolo operacional de
`cifra::reserve_sequence`, chamado por `seal` com o observador DMA ativo.

Seja $J_A=(0,\ldots,q-1)$ a projeção do diário validado para a ficha $A$.
Sob o bloqueio exclusivo do mesmo arquivo, a reserva faz
$J_A\leftarrow J_A\mathbin{\|}q$ e sincroniza arquivo e diretório antes de
retornar $q$. Uma interrupção depois desse commit consome $q$ mesmo que
nenhum ciphertext seja produzido: a próxima reserva retorna $q+1$.
Não há transição de rollback que remova uma reserva completa. Um append
parcial torna o diário inválido e impede novas reservas; não se truncam
registros para recuperar um contador potencialmente já usado.

O observador é verificado durante a espera não bloqueante do lock, nas
leituras/gravações de até 65536 bytes, na validação de cada registro e antes
do retorno. A espera do lock usa pausas de 50 ms e a operação tem prazo
cooperativo de 30 s. Exceções fazem o comando sair pelos mesmos destruidores
de limpeza dos segredos. Esses limites não são prazos de tempo real para
`open`, `fsync` ou syscalls bloqueadas no kernel; também não implementam a
exclusão física DMA de R3. As garantias dependem de arquivo estável,
cooperação no mesmo lock, armazenamento honesto e ausência de rollback
externo do diário. Não há demonstração de segurança física ou criptográfica
nova; os testes verificam transições de estado e não reutilização de IV.

## 8. Fluxo de dados e autenticação

A máscara por arquivo é:

\[
N=H'^{1024}(\mathrm{ASCII}(\text{RXC/PRE/v15})\parallel DEK).
\]

Para o bloco de arquivo \(j=0,1,\ldots\):

\[
J_j=BE8192((\operatorname{intBE}(V_q)+j+1)\bmod2^{8192}),
\]
\[
R_j=J_j\oplus N,\qquad Q_j=P_{1024}(R_j),
\]
\[
Z_j=E_{DEK}(Q_j),\qquad
\boxed{S_j=Z_j\oplus R_j.}
\]

Finalmente:

\[
\boxed{D_j=P_j\oplus MSB_{|P_j|}(S_j),}
\]
\[
\boxed{P_j=D_j\oplus MSB_{|D_j|}(S_j).}
\]

Não há padding. A cauda usa somente o prefixo necessário de \(S_j\). O
ciphertext tem o mesmo tamanho do plaintext.

A camada externa usa AES-256-GCM. A cifra própria e seus custos permanecem:

\[
K_A=\operatorname{HKDFExpand}(KDK,info(\text{RXC/AEADKEY/v15}),32),\quad N_A=challenge[0:12].
\]
\[
(C,\tau)=\operatorname{AES256GCM.Seal}(K_A,N_A,D,AAD=U),\quad |\tau|=16.
\]

K_A é derivada antes de apagar KDK, em domínio independente de DEK e K_MAC.
O cabeçalho inteiro U participa da derivação de K_A e do AAD. Salt, challenge
novos e a reserva de sequência continuam obrigatórios; repetir todo o cabeçalho
com a mesma chave é proibido. GCM não substitui as verificações anteriores.
Na recuperação, a tag Argon2id é verificada antes de abrir GCM. O resultado
provisório de GCM fica em memória protegida e só é usado como D após validar
sua tag. Só então a inversa CTR-FF produz P.

A autenticação adicional preservada é:

\[
\boxed{tag=A_{32}(\text{RXC/TAG/v15},U\parallel T\parallel C\parallel\tau;K_{MAC}).}
\]

A recuperação ocorre nesta ordem:

\[
\text{pré-validação}\to\text{admissão de memória}\to
K,s,U,\pi\to K^\star\to Y\to T'
\to KDK\to(DEK,K_{MAC})\to tag'\to\text{verificação}\to P.
\]

Na recuperação, KDK e MAC usam o target externo T, como nas fórmulas acima;
as duas comparações são sempre calculadas antes da decisão final:

\[
ok=CTEq(T',T)\mathbin{\&}CTEq(tag',tag).
\]

O acumulador de CTEq é \(d=\bigvee_i(a_i\oplus b_i)\); o retorno é \(d=0\).
O laço x86-64 depende apenas do comprimento público. Não sai no primeiro erro,
e o código não depende de o compilador preservar essa propriedade em C++.
Nenhum plaintext é entregue se qualquer verificação falhar. Todas as falhas de
`unlock` usam a mesma mensagem e código 2 (interrupção explícita: 130).
Isso não torna todo o protocolo temporalmente constante: formato e política
são rejeitados cedo, e Argon2id/RandomX continuam tendo comportamento próprio.

## 9. Fragmentos XOR na RAM

Para cada valor secreto ativo \(X\in\{K,\pi,KDK,DEK,K_{MAC},RK_i,Q_i,N\}\), o
armazenamento é:

\[
A_X\xleftarrow{\$}\{0,1\}^{8|X|},\qquad B_X=A_X\oplus X,
\qquad \boxed{X=A_X\oplus B_X.}
\]

\(A_X\) vem do CSPRNG. Os fragmentos ficam em alocações separadas, bloqueadas
em RAM e marcadas com MADV_DONTDUMP. Nas rotinas dedicadas x86-64, a
reconstrução de palavra/byte é consumida logo em registradores para soma
BLAKE2b, primeira transformação do schedule ou XOR do bloco. Não há garantia
de que estados intermediários de Argon2id, BLAKE2b, BlaMka, VM ou kernel
permaneçam fragmentados.

## 10. Formato e limites

O contêiner é:

\[
U\parallel C\parallel tag\parallel\tau.
\]

Os primeiros 2560 bytes são \(U\). O tamanho total é \(2608+|P|\), para
\(|P|\le64\) MiB. K, T, \(K^\star\), Y, KDK, DEK e \(K_{MAC}\) não são
serializados.

O pool pré-aloca uma matriz protegida de 1 GiB por operação admitida. A API
reutiliza esse bucket sequencialmente e limpa cada empréstimo. Um mutex/fila
por processo e `flock` por UID serializam o trabalho completo. Há até 64
esperas por processo e prazo de 60 s; polling de 250 a 281 ms usa jitter do
CSPRNG independente dos segredos. O orçamento admitido é 2 GiB, exigindo RAM
disponível e MEMLOCK suficientes e no máximo 70% da RAM física e dos limites
visíveis `memory.max`/`memory.high` do cgroup v2. Pressão temporária de memória
mantém a operação esperando até o prazo; limites incompatíveis são recusados.
Não reserva 70% de toda a RAM
à força. Outros UIDs, namespaces ou programas podem consumir RAM depois da
verificação; portanto não há garantia de impossibilidade de OOM.

Os pisos compilados/executados são m>=65536 KiB, t>=4, p>=1; arquivos exigem
o perfil autenticado 1048576/4/p_U. São restrições de software, não enforcement físico
em hardware. O piso de época é monotônico pelas APIs fornecidas enquanto o
keyring é preservado. Contra root, rollback de VM/kernel ou reprovisionamento
com política antiga, é necessário contador TPM/HSM ou serviço externo confiável,
não implementado nesta versão. Um HSM não exportável não pode simplesmente
fornecer bytes a Argon2id sem interface apropriada.

BLAKE2b é um hash, não cifra AEAD. A composição é CTR-FF próprio, seguido
por AES-256-GCM externo e MAC Argon2id; o pré-MAC de cabeçalho é preservado. Ed25519 usa
SHA-512 internamente, conforme seu padrão. SHA-256 do arquivo `SHA256SUMS`
continua sendo apenas verificação do pacote.

A renovação do IV diário não revoga quem já conhece a chave. A árvore de IVs
não implementa KEKs, multicast nem exclusão de membros da RFC 2627. Esta
composição não recebeu auditoria criptográfica; vetores funcionais não provam
resistência contra ataques de criptoanálise, hardware especializado ou acesso
privilegiado ao processo.

Referências: RFC 2627 §5.4; RFC 5869 §§2.3 e 3.3; RFC 9106 §§3.2, 3.3, 3.5
e 3.6.

## 11. Estado desta candidata

Esta versão usa schema 15 e suite 5; rejeita envelopes anteriores sem fallback.
A v11 original é preservada separadamente. O keyring rxc15 é distinto dos anteriores.
A chave AES-GCM K_A fica fragmentada entre chamadas; a inicialização EVP exige
reconstrução transitória em buffer bloqueado e DONTDUMP, apagado imediatamente.
O contexto OpenSSL usa o alocador protegido existente e é apagado na liberação.
Não se afirma mascaramento do estado intermediário AES/GHASH.
O roundtrip completo ainda depende de MEMLOCK/RAM suficientes.




## Aquisição e proteção do salt — proposta #04

S tem 1280 bytes, mas NÃO é serializado em claro. R é a entrada de 1280 bytes remota ou de --salt; O tem 32 bytes novos de getrandom(GRND_NONBLOCK). EINTR/leituras curtas são tratados; erro, EAGAIN ou zero abortam.

D = ASCII("RXC/SALT/storage/v1") || 00 ao selar; saltgen usa "RXC/SALT/file/v1".
C = LE32(data) || LE32(grupo) || LE32(usuario) || LE32(sequencia); saltgen usa zeros.
S = concatenação, i=0..19, de BLAKE2b-512(D || R || O || C || LE32(i)).

KEK = primeiros 32 bytes de HMAC-BLAKE2b(pepper, ASCII("RXC/SALT-WRAP/KEK/v15")).
W_s = AES-256-KW(KEK, S), com IV padrão do AES Key Wrap e saída de 1288 bytes.
S = AES-256-KW-Unwrap(KEK, W_s), após verificar gate e antes do KDF pesado; erro aborta sem liberar texto.

O campo iniciado no offset 32 contém W_s. Challenge começa em 1320; data/grupo/usuário/sequência em 1352/1356/1360/1364; IV em 1368; política em 2392; nonce PoW em 2520; gate em 2528. Cabeçalho: 2560 bytes. Cifra final: U || C || tagArgon2(32) || tagGCM(16).

O salt em claro continua sendo a entrada da inicialização matemática da cifra. A proteção usa o pepper do dispositivo já previsto no protocolo, não a chave AES das mensagens de proposta. O envelope completo autentica W_s com gate e AEAD; a integridade interna do Key Wrap não substitui essas verificações.

O contador TPM2 foi integrado na candidata 15.1.0, conforme a adenda #04 abaixo. A validacao em hardware real permanece pendente.


## Preenchimento herdado da proposta #05 e atualizado na v15

O formato atual é RXCIFR15; versões anteriores foram preservadas separadamente. O preenchimento de blocos é executado por AVX2 e mantém a mesma permutação BlaMka e o mesmo endereçamento Argon2id. A condição independente é (pass == 0 && slice < 2), NÃO todo o primeiro passe.

Após concluir slice 1 de pass 0 em todas as faixas, cada intervalo [memória + lane*lane_length, memória + lane*lane_length + 2*segment_length) em blocos de 1024 bytes é invalidado por CLFLUSH, entre MFENCEs. As threads são fixadas a núcleos distintos disponíveis na máscara de CPU antes de preencherem segmentos. O cache RandomX usa o mesmo preenchimento, p_U threads fixadas e a mesma transição de fase. AVX2 e CLFLUSH são obrigatórios; não há fallback escalar no motor.

Afinidade não equivale a reserva exclusiva de núcleo. Cache compartilhado e hipervisor permanecem parte do modelo de implantação; não se alega imunidade a canais laterais. A adenda #04 abaixo acrescenta o contador TPM2, com validacao fisica ainda pendente.




## Perfil autenticado por topologia — proposta #06 na v15

Na criacao, p_U e o numero de pares distintos (physical_package_id, core_id) entre as CPUs permitidas por sched_getaffinity. Usa-se um processador logico de cada nucleo fisico; p_U deve estar entre 1 e 64. Topologia indisponivel ou acima de 64 e recusada explicitamente. A politica assinada tem p_U nos campos de vias do KDF (offset36) e do cache (offset48); o cabecalho repete p_U no offset20. Valores divergentes sao recusados. policy-sign detecta a topologia por padrao; --lanes N permite assinar o perfil do host de destino, validado novamente ao selar.

A leitura conserva p_U autenticado e nunca o recalcula com outro valor. O host leitor precisa disponibilizar pelo menos p_U nucleos fisicos; utiliza os primeiros p_U da ordem de CPUs permitidas. Hosts com mais nucleos preservam os bytes e custos registrados. Hosts insuficientes abortam antes de alocar a matriz.

Custos: KDF m=1048576 KiB, cache m=262144 KiB, ambos t=4 e p=p_U. O Argon2 arredonda o numero de blocos para m_prime=4*p_U*floor(m/(4*p_U)); o parametro m original continua no H0. No cache RandomX, os bytes entre m_prime*1024 e m*1024 sao zerados, pois o enderecamento RandomX continua cobrindo a capacidade fixa. O preenchimento usa uma thread protegida e fixada por via em cada slice, com barreira de join antes do slice seguinte. A invalidacao CLFLUSH ocorre apos pass0/slice1 em todas as vias.

Toda entrada password X e pre-digerida: X_h=BLAKE2b-512(X), campo LE32(64)||X_h. Secret e AD nao sao substituidos. A derivacao publica anterior ao envelope (arvore de IV e desafio) conserva p=4 fixo, para estabilidade entre hosts. O caminho wide_state passa t=4 e o p do contexto autenticado; nao usa o parametro historico t=3.

A implementacao do contador #04 consta na adenda abaixo; sua validacao em hardware permanece pendente. Testes sinteticos nao demonstram imunidade a TMTO, ASICs ou canais laterais. Consulte VALIDACAO.md para separar testes aprovados dos bloqueados.


## Adenda #04 — contador TPM2 na candidata 15.1.0 (equacoes v0.17)

A derivacao anterior do salt e ampliada sem alterar o layout RXCIFR15:

M = purpose || 0x00 || remote[1280] || CSPRNG_OS[32]
    || LE32(day) || LE32(group) || LE32(user) || LE32(sequence)
    || ASCII("RXC/TPM-NV/v1") || 0x00 || TPM_Name[34] || BE64(counter).
S = concatenacao, para i=0..19, de BLAKE2b-512(M || LE32(i)).

purpose permanece RXC/SALT/file/v1 ou RXC/SALT/storage/v1. S possui 1280 bytes,
acima do minimo de 32 bytes da proposta. O counter e o resultado de um
incremento de indice TPM2 NV de oito bytes, inicializado, persistente
(sem ORDERLY), com Name SHA-256 fixado na configuracao. Exige-se after=before+1;
falhas, concorrencia detectada e overflow abortam. O Name inclui 000b e o hash
da area publica; nao representa identidade global nem atestacao do equipamento.
O contador e previsivel; a entropia vem das fontes aleatorias existentes.

W_s=AES-256-KW(KEK,S) e a autenticacao do envelope permanecem iguais.
A abertura usa S recuperado de W_s e nao consulta/incrementa o TPM.
Novos salts exigem o perfil descrito em TPM-COUNTER.md. Nao se reduzem
custos Argon2id, MEMLOCK ou protecoes. A alternativa HTTP nao foi adotada.

## Adenda #38.R4 — gerações da chave de cache da VM (06/12/2026)

Seja \(K_i\) a chave retida pela VM na geração \(i\), \(S_i\) o intervalo
de bytes que contém seu valor e \(A_i\) a alocação protegida usada pela string,
quando existir. Seja \(B_i\) o endereço do cache associado.

O caminho anterior de troca fazia \(K_i\gets K_{i+1}\) por atribuição de
`basic_string`. Se \(|K_{i+1}|<|K_i|\), a capacidade podia permanecer alocada
com parte de \(K_i\) após o novo tamanho lógico. Invalidar apagando apenas
\(|K_{i+1}|\) e executar `clear()` não eliminava essa geração antiga.

A transição atual, quando \(K_i\ne K_{i+1}\) ou \(B_i\ne B_{i+1}\), é:

\[
\operatorname{checkDMA}\prec
\operatorname{wipe}(S_i)\prec
\operatorname{retire}(A_i)\prec
\operatorname{setCache}(B_{i+1})\prec
\operatorname{copy}(K_{i+1})\prec
\operatorname{checkDMA}.
\]

`retire` troca a string somente com uma string vazia e destrói o proprietário
anterior antes da nova atribuição. Para storage heap, o alocador protegido
apaga toda a região antes de `munmap`; para string curta, o wipe explícito
apaga os bytes inline antes de diminuir o tamanho. Não se troca uma chave
curta diretamente com outra, evitando caudas em temporários.

Falha em qualquer etapa guardada invalida a VM, apaga seus intermediários e
retira também o storage da chave que estiver retida. Após `invalidate()`:

\[
\operatorname{invalidated}=1,\quad \operatorname{pipelineReady}=0,\quad
K=\epsilon,\quad \operatorname{cachePtr}=\varnothing,\quad
A_{\mathrm{VM\ key}}=\varnothing.
\]

A ausência de alocação heap não significa que a representação inteira do
objeto C++ seja zero: seus metadados válidos permanecem. O invariante aplica-se
aos bytes de chaves manipulados pelas APIs, não a mutações diretas dos campos
internos pela aplicação. A mesma chave com o mesmo cache é reutilizada sem
troca desnecessária de geração.

As relações criptográficas, formato de saída, KDF, TPM2 e custo Argon2id
permanecem iguais. Esta adenda define o ciclo de vida de memória de R4.
Testes do caminho de software e de limpeza não demonstram a exclusão DMA
global de R3 nem a conclusão da proposta #38 inteira.


## Adendas canônicas da revisão DMA de 06/12/2026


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

## Adenda #07 — verificação redundante do Argon2id

O preenchimento verifica dois contadores de passe, \(u\) crescente e \(d\)
decrescente, com \(u+d=t\). Após concluir a fatia \(s\in\{0,1,2,3\}\) do
passe \(u\), o número acumulado de fatias concluídas é \(4u+s+1\).
A aceitação final exige simultaneamente \(u=t\), \(d=0\) e \(4t\) fatias.

Nas derivações que retornam bytes, execute duas vezes a mesma construção
e os mesmos parâmetros. Denote por \(M_i\) os bytes da matriz final e por
\(Z_i\) a saída candidata de comprimento solicitado da execução \(i\).
Calcule, em cada execução:

\[
D_i=\operatorname{BLAKE2b}_{128}
 (\texttt{RXC/ARGON2ID/MATRIX-CHECK/v1}\parallel M_i).
\]

A matriz é reutilizada e limpa entre execuções. Os bytes de \(M_i\) são
lidos na ordem da memória da mesma máquina; este diagnóstico não é um
valor de protocolo, não é serializado nem altera a KDK. Devolva \(Z_1\)
somente se \(D_1=D_2\) e \(Z_1=Z_2\) e as verificações de execução
tiverem passado. Uma divergência limpa a matriz e a saída sob controle
da operação e impede a publicação; a CLI retorna erro sem indicar a
fatia que divergiu. A construção matemática da cifra e do formato
RXCIFR15 não mudam.

Os workers de preenchimento do cache também usam os contadores. A
dupla execução integral e a comparação de saída são específicas da
função que devolve bytes de derivação. O trabalho fictício usa apenas
aritmética pública e quantidade aleatória limitada, sem afetar o
estado de cifra. Não há garantia de mascaramento físico. A repetição
temporal compartilha CPU, código e entradas: erros iguais nas duas
execuções, ou que alterem a verificação, podem escapar. Não é prova
contra manipulação de hardware. Duplica o preenchimento da KDF, não
seu tamanho de matriz; o custo exato deve ser medido no host.

## Adenda #08 — diversificação temporal sem mudar o Argon2id

Para cada passe \(p\) e fatia \(s\), amostre a permutação uniforme
\(\pi_{p,s}\) das \(L\) faixas com o CSPRNG local. Crie os workers na
ordem \(\pi_{p,s}(0),\ldots,\pi_{p,s}(L-1)\). A permutação não altera o
ID da faixa, a ordem de blocos dentro dela, os índices de referência
nem a barreira entre fatias. A ordem real de execução continua sujeita
ao escalonador. Conforme as dependências do Argon2id, outra faixa não
pode referenciar o segmento atualmente sendo escrito na mesma fatia.

Entre os dois grupos de rodadas AVX2 de cada compressão, avance um estado
pseudoaleatório público semeado pelo CSPRNG para o worker e faça de
zero a sete passos de aritmética sem usar os operandos da cifra. Não há
essa operação sobre a própria matriz. As somas BlaMka, rotações e XORs
de \(G\) permanecem idênticas. A verificação redundante da #07 continua
adaptada ao mesmo resultado, inclusive com cronogramas variados.

A expressão \(G(A\oplus R_1,B\oplus R_2)\) seguida de desfazer XOR
não é equivalente a \(G(A,B)\): BlaMka contém soma modular e
multiplicação. Não foi implementado um mascaramento algébrico dos
registradores com essa expressão. A diversificação não é garantia de
resistência a DPA/EMA nem prova de que os registradores não contêm
intermediários. Isso exigiria uma construção mascarada validada e
medições de vazamento no hardware-alvo.

O verificador de perfil de energia apenas lê os controles do Linux.
Turbo/boost e estados ociosos profundos são uma configuração do host;
a cifra não altera a configuração global nem a usa como prova de
ausência de vazamento.

### Modelo funcional de três compartilhamentos (não ligado ao motor)

Para \(x=x_0\oplus x_1\oplus x_2\), XOR, deslocamento e rotação são
lineares e aplicados a cada compartilhamento. Para o produto booleano
\(x\land y\), inicialize \(z_i=x_i\land y_i\); para cada \(i<j\),
amostre uma palavra nova \(r_{ij}\), aplique XOR de \(r_{ij}\) a
\(z_i\) e de \(r_{ij}\oplus(x_i\land y_j)\oplus(x_j\land y_i)\) a
\(z_j\). A recomposição resulta em \(x\land y\).

O modelo usa esses produtos numa rede de carries para a soma modular,
e composição de parciais com soma para multiplicar os 32 bits baixos.
Isso preserva \(x+y+2(x\bmod 2^{32})(y\bmod 2^{32})\bmod 2^{64}\)
e permite testar G sem a incorreta aplicação de XOR à entrada de uma
operação não linear. A igualdade algébrica, por si só, não assegura
mascaramento de segunda ordem em hardware real. O modelo de referência Python não está no caminho de derivação. O
perfil experimental nativo aplica as mesmas operações em três
compartilhamentos, com redução carry-save para os parciais do produto.
As partes são recompostas só após as duas permutações e o XOR de
realimentação. A máscara nativa é o perfil padrão.

## Adenda #09 — restrição de execução na CPU

A admissão de `L` faixas requer `L+1` núcleos físicos elegíveis:
cada CPU selecionada pertence à máscara permitida e está online, e
nenhuma irmã dessa CPU está online. As `L` faixas mantêm a dependência
e a agenda de blocos da versão anterior; o núcleo adicional executa
o monitor coordenador. As barreiras de x86-64 e a política de
especulação do kernel não entram em H0, G, KDK nem no envelope.
Falhas de admissão ou mudança observada de topologia recusam a
operação sem devolver a matriz.

## Adenda #10 — cadeia de sessão em memória

Seja \(Q\) a raiz de 64 bytes obtida com o Argon2id completo após
autenticar o identificador público \(I\) e provisionar uma entrada
secreta compartilhada. Para cada direção \(d\) e intervalo \(N\), use
\(C(\ell,n)=\ell\parallel I\parallel d\parallel BE32(N)\parallel BE64(n)\).
Apenas o papel local (enviar/receber) fica fora da derivação, permitindo
que as duas pontas da mesma direção concordem.

Defina \(H_k(x)=\operatorname{HMAC\text{-}SHA512}_k(x)\). A raiz
inicial é \(R_0=H_Q(C(\texttt{RXC/SESSION/INIT/v1},0))\).
O material de uso único e o sucessor do passo \(n\) são:
\[
P_n=H_{R_n}(\texttt{payload}),\qquad
R_{n+1}=H_{R_n}(\texttt{advance}).
\]

O pacote usa AES-256-GCM com os primeiros 32 bytes de \(P_n\), nonce
\(0^{32}\parallel BE64(n)\) e AAD
\(C(\texttt{RXC/SESSION/DATA/v1},n)\). A raiz anterior é limpa no
avanço. Só a primeira abertura autenticada do próximo pacote avança o
receptor; o emissor não recupera um contador consumido. Não há wrap.

Após \(N\) pacotes sob a última renovação, obtenha a nova raiz
\(Q'\) com Argon2id completo usando segredo fresco independente.
No contador corrente \(n\), a renovação instala
\[
R'_n=H_{Q'}(H_{R_n}(C(\texttt{RXC/SESSION/REFRESH/v1},n))).
\]
A renovação não modifica \(n\). O salt do Argon2id de sessão segue a
mesma codificação \(C\), com rótulo `RXC/SESSION/ARGON2ID/v1` e os
campos direção e intervalo em zero. A cadeia não altera a KDF ou o
envelope dos arquivos arquiváveis. Não há recuperação automática de
comprometimento sem uma fonte fresca compartilhada por outro canal
autenticado e confidencial.

## Adenda #11 — invólucro opaco para arquivos RXCIFR15

Para capacidade pública \(c\), defina \(t=c+24\). O volume contém
salt aleatório \(S\) de 32 bytes, seguido de oito registros de
\(t\) bytes. Inicialize todo o volume com CSPRNG. Para cada credencial
\(P\), derive \(Q\) de 64 bytes com Argon2id do perfil completo e
segredo do host, usando salt
\(\texttt{RXC/OPAQUE/ARGON2ID/v1}\parallel S\).
Calcule \(L=\operatorname{HMAC\text{-}BLAKE2b}_{Q}
(\texttt{RXC/OPAQUE/POSITION/v1})\). Use
\(i=L_0\bmod8\) e \(j=(i+1+(L_1\bmod7))\bmod8\).
O primeiro arquivo vai em \(i_a\); o segundo vai em \(i_b\), ou em
\(j_b\) se \(i_b=i_a\).

A chave AEAD é HKDF-Expand do projeto sobre \(Q\), com informação
\(\texttt{RXC/OPAQUE/AEAD/v1}\) e comprimento de 32 bytes.
Para um arquivo \(F\) de comprimento \(m\leq c\), o texto do
registro é \(BE64(m)\parallel F\parallel 0^{8(c-m)}\), autenticado e
cifrado com AES-GCM. No slot \(s\), use nonce de 12 bytes
\(0^{88}\parallel s\) e dados associados
\(\texttt{RXC/OPAQUE/RECORD/v1}\parallel S\parallel BE64(t)\parallel s\).
O tamanho fixo do tag é 16 bytes. A extração aceita exatamente um
registro autenticado para a credencial. Estes índices e registros não
mudam o formato ou a matemática interna de um arquivo RXCIFR15.

### Revalidação #05 após o mascaramento da #08

A compressão mascarada processa **quatro** chamadas independentes de
\(G\) em paralelo com AVX2, usando um vetor de quatro palavras de
64 bits para cada compartilhamento. Cada palavra recebe seus próprios
bits aleatórios. As portas booleanas, os carries e produtos parciais
são calculados por lane SIMD e a etapa diagonal preserva seu
permutador. O resultado recomposto é igual à referência escalar.

O motor da cifra continua exclusivo Argon2id, com afinidade física
da #09 e `CLFLUSH` após a metade independente do primeiro passe
(pass 0, fatia 1). Nem AVX2 nem a limpeza de cache tornam Argon2id
imune a canais laterais na metade dependente dos dados.

## Adenda #12 — evolução de um verificador de custo

No registro independente `RXCOST01`, cada camada \(i\) codifica idade
de política \(e_i\), memória \(m_i\), passes \(t_i\) e salt aleatório
\(S_i\) de 32 bytes. Os campos de política são BE64, BE32 e BE32.
O domínio do salt da camada é
\[
D_i=\texttt{RXC/COST-VERIFIER/LAYER/v1}\parallel
BE64(e_i)\parallel BE32(m_i)\parallel BE32(t_i)\parallel i\parallel S_i.
\]
Para \(X_0\) igual à credencial, calcule
\(X_{i+1}=\operatorname{Argon2id}_{m_i,t_i,p=4}(X_i, D_i;\pi)\),
com pepper local \(\pi\) e saída de 64 bytes. O registro guarda
somente o último \(X\) e os metadados necessários para verificar a
credencial desde a primeira camada. Uma atualização recebe o último
\(X\) autenticado como entrada, não a credencial.

O tag de 32 bytes é o prefixo de HMAC-BLAKE2b sobre a codificação
canônica, com chave derivada por HMAC-BLAKE2b do pepper no domínio
\(\texttt{RXC/COST-VERIFIER/AUTH/v1}\). Verifique o tag antes de
executar custos vindos do registro. Época e passes crescem
estritamente; memória permanece no limite qualificado de 1 GiB.
O piso local de época é externo ao registro. Não muda a derivação
nem o formato dos arquivos RXCIFR15.

## Adenda #13 — composição v3 do salt e testemunho do TPM

Mantém-se o CSPRNG do kernel de 64 bytes e adicionam-se 32 bytes
\(C\) de RDSEED/RDRAND e as amostras de TSC \(T_0<T_1\) em
uma mesma CPU lógica. Identifique esse bloco no material com
`RXC/SALT/CPU-SAMPLE/v1`, NUL, \(C\), LE64 de \(T_0\) e LE64
de \(T_1\). Em VM, o desafio de 32 bytes é BLAKE2b-256 do domínio
`RXC/SALT/VM-CHALLENGE/v1` com NUL, VMGenID, CSPRNG, \(C\) e
ambos os TSC em LE64; a seed de resposta é obrigatória e entra no
bloco assinado da #39. As demais entradas permanecem e são
processadas pelos 20 blocos BLAKE2b habituais sob domínios v3.

Dado o último valor durável \(W\) e a leitura atual \(H\) do índice
NV com nome fixado, só prossiga se \(H=W\). Exija que o incremento
produza \(H+1\) e sincronize o novo testemunho antes de usar
\(H+1\) no salt. Não interprete TSC como prova de execução nativa
ou a igualdade de dois estados revertidos como prova de atualidade.

## Porta do padding autenticado e transporte WAV na linha reconciliada

Nos pacotes novos do CLI, para o texto claro de comprimento L ≤ 64 MiB,
N = 1024 · (⌊(L+8)/1024⌋+1), e a entrada efetiva do CTR é
P || R[0:N-L-8] || LE64(L). R é o prefixo de uma resposta de 1.024
bytes já decodificados de Base64 e validados; não há requisição na
decifragem. O bit 63 da palavra de comprimento identifica N e entra
nos campos de autenticação e de derivação do cabeçalho. Sob falha
de autenticação, o programa não devolve dados. Após autenticar e
desfazer CTR, exige que L seja canônico para N e limpa o sufixo
descartado. Com bit 63 limpo, a leitura de arquivos sem padding
não muda. Isso não converte o perfil de escrita reconciliado
RXCIFR17 em RXCIFR15.

O transporte WAV v2 aceito mantém as subchaves, a autenticação e a
permutação de [EQUACOES-WAV-28.md](EQUACOES-WAV-28.md).
O payload interno autenticado pode ser RXCIFR15, RXCIFR16 ou
RXCIFR17, com ou sem padding em formatos admitidos. A validação do
envelope interno permanece separada e obrigatória. A expansão de
payload não muda a capacidade física do WAV. Para o perfil de
escrita RXCIFR17, o tamanho interno de preflight é N+2560+32.

Na versão reconciliada, o bloco B[j] do perfil #29 é o bloco **lógico**
`rx_matrix_block(inst,j)`, não uma posição física fixa. A cauda de
entrada do passeio preserva os XORs do perfil grafo RXCIFR17, quando
ativo. A verificação redundante de integridade conserva a mesma
operação determinista. A seleção permanece opcional e autenticada.
