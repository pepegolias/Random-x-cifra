# Proposta #28: integração WAV

O WAV PCM com permutação de amostras substitui oficialmente a codificação
aritmética da proposta. O envelope integrado (v2) encapsula o RXCIFR15 sem
alterar seu formato nem substituir a autenticação interna. O utilitário
Python v1 permanece somente para ler ou testar o protótipo anterior.

## Uso integrado em Linux

```sh
make -f Makefile.cifra
build-cifra/randomx-cifra seal --in original --out audio.wav --key chave.bin \
  --target-out segredo.target --iv-user usuario.iv --iv-state contadores.ivlog \
  --cover-wav original.wav
build-cifra/randomx-cifra unlock --in audio.wav --out recuperado \
  --key chave.bin --target segredo.target
```

Use os mesmos arquivos de chave, target e as mesmas condições normais de
provisionamento do pepper. Não existe chave WAV avulsa no v2. Sem
`--cover-wav`, `seal` continua a produzir RXCIFR15 normal. `unlock` reconhece
RIFF pelo conteúdo, não pela extensão; `info` continua reservado ao formato
RXCIFR15 aberto. O caminho WAV não cria um RXCIFR15 intermediário em disco.
O WAV original deve ser PCM canônico 16 bits, mono/estéreo, até 64 MiB.
Capas que não comportam os dados são rejeitadas antes de reservar um IV.

## Especificação do envelope v2

Veja a [especificação matemática da #28](EQUACOES-WAV-28.md) para capacidade,
ordem, recuperação e a prova do invariante dos histogramas.

A permutação e a identidade de histogramas por bloco de 512 bytes são as
mesmas descritas no apêndice. No v2 a ordem dos pares usa HMAC-BLAKE2b-512
sobre o deslocamento do bloco (LE64), com offset e passo derivados dos
dois primeiros LE64 e passo ajustado a ser coprimo com o número de pares.

Para a representação normalizada C (cabeçalho WAV intacto, paridade das
amostras zerada), F = BLAKE2b-256(`RXC/WAV/v2` || C). Primeiro,
P = HMAC-BLAKE2b-512(K_principal, target). Em seguida, R é a saída de 64
bytes do motor Argon2id do projeto com P como entrada (com o prehash
BLAKE2b-512 que o motor já aplica), F como sal, pepper em K nativo e
`RXC/WAV/v2` em X nativo. O perfil é fixo: 1 GiB, t=4, p=1. Não há
uma verificação rápida da chave principal introduzida pelo envelope,
mesmo que target e pepper se tornem conhecidos. O WAV acrescenta uma
derivação sequencial às operações, sem reduzir os custos do RXCIFR15.

HKDF-Expand (HMAC-BLAKE2b-512, 32 bytes de saída) deriva três chaves
de R sob os rótulos `RXC/WAV/v2/order`, `RXC/WAV/v2/header` e
`RXC/WAV/v2/body`. A chave principal não é usada diretamente como
chave de cifra do WAV. As credenciais e temporários passam pelas
proteções de memória e pelo alocador OpenSSL do executável.

Um nonce de 12 bytes do gerador do projeto é seguido de tamanho LE32
cifrado + tag de 16 bytes e de contêiner cifrado + tag de 16 bytes.
Cabeçalho e corpo usam AES-256-GCM sob chaves distintas. O AAD do
cabeçalho é o domínio || F; o do corpo acrescenta o tamanho cifrado
e sua tag. Valida-se o tamanho antes de alocar o corpo e nenhuma
saída é publicada sem as autenticações externa e interna.

## Validação e limites

`make -f Makefile.cifra wav-test` executa a regressão de transporte com
amostras e uma derivação sintéticas. `make -f Makefile.cifra wav-native-test`
repete a regressão com Argon2id real em um host compatível. Os dublês de
plataforma existem somente no binário de teste. Isso não certifica
bloqueio real de memória, DMA, TPM,
nem constância de tempo. O WAV não resiste a edição/transcodificação e
preservar o histograma alinhado não é garantia contra outras análises.
O v2 não abre arquivos Python v1; para esses, use o extrator abaixo
com a chave original do protótipo.

# Apêndice: protótipo Python v1 (legado)

Utilitário opcional, local e separado do executável C++. Empacota somente
contêineres RXCIFR15 já cifrados. Extrai os mesmos bytes; a autenticação
interna do contêiner continua sendo responsabilidade do comando `unlock`.
O formato do RXCIFR15, seus parâmetros e suas chaves não mudam.

## Uso em Linux

Requer Python 3.10+ e `cryptography` 44+ com suporte a Argon2id no backend
OpenSSL. Validado com `cryptography` 50.0.0. Use uma chave aleatória
independente de 32 bytes, recebida por descritor dedicado. Não reutilize
a chave, o pepper ou o target da cifra. Mantenha a chave nova em local
separado, protegido e com cópia de recuperação.

```sh
python tools/wav_envelope.py pack --cover original.wav --in dados.rxc \
  --out audio.wav --key-fd 3 3< chave-wav.bin
python tools/wav_envelope.py unpack --in audio.wav --out recuperado.rxc \
  --key-fd 3 3< chave-wav.bin
python tests/cifra/wav_envelope.py -v
```

A entrada deve ser RIFF/WAVE PCM canônico de 16 bits, mono ou estéreo, com
chunks `fmt ` e `data`, até 64 MiB. Não sobrescreve arquivos. Capacidade
depende da gravação; silêncio, entre outras entradas, pode não comportar
um contêiner. O limite teórico é 16 bytes por bloco de 512 bytes, antes da
sobrecarga de 48 bytes. A capacidade real pode ser muito menor.

## Método e invariantes

Em cada bloco alinhado completo de 512 bytes após o cabeçalho, agrupe as
amostras por canal e pela palavra de 16 bits sem o bit menos significativo.
Emparelhe ocorrências sucessivas de cada grupo. Um par com paridades
opostas representa um bit, dado pela paridade da primeira amostra. Trocar
a ordem do par muda o bit sem mudar as posições elegíveis nem o conjunto
de valores daquele bloco. Cada amostra alterada difere em no máximo 1.

Para cada byte de valor b e bloco B, a saída satisfaz
`contagem_saida(B,b) = contagem_original(B,b)`. Portanto, para qualquer
referência fixa, a entropia de Shannon e o qui-quadrado baseados nas
frequências de bytes são idênticos aos do WAV original nesses blocos.
O primeiro bloco e o trecho final parcial não são alterados. É uma transformação
por permutação local, não a codificação aritmética inversa da proposta.

O sal é SHA-256 do domínio de versão, cabeçalho WAV e amostras com a paridade
zerada. Argon2id (64 MiB, t=3, p=1) recebe a chave binária independente e
gera a raiz da qual HMAC-SHA-256 separa três subchaves. Uma ordena os pares
dentro de cada bloco; as outras autenticam tamanho e corpo separadamente
com ChaCha20-Poly1305 e vinculam ambos ao sal. O quadro embutido é nonce
aleatório de 12 bytes, tamanho de 4 bytes cifrado com tag de 16 bytes e
contêiner cifrado com tag de 16 bytes. Não há marcador RXC público no WAV
inserido pelo utilitário. Nenhuma saída é publicada antes da autenticação.

## Limites

- Preservar histogramas não garante indistinguibilidade: reuso da mesma
  capa, comparação com o áudio original, análise temporal, outras janelas
  ou testes de pares podem detectar mudanças. Use capas distintas e não
  trate este envelope como garantia de que o arquivo não será identificado.
- Recompressão, edição, filtros, ajustes de volume ou transcodificação
  podem destruir o conteúdo. Guarde separadamente o contêiner original.
- A reversibilidade é dos bytes do RXCIFR15, não das amostras originais.
  Este protótipo não garante tempo constante ou memória bloqueada no
  processo Python. Ele não recebe os segredos do processo de cifragem.
- A validação estrutural na entrada não verifica as tags internas da cifra.
  Os testes de CLI usam cabeçalhos sintéticos, verificam recuperação,
  rejeição de adulteração e chave errada e decodificação WAV com FFmpeg
  quando disponível. Não são uma auditoria do protocolo nem uma avaliação
  de esteganálise em um corpus de mídia.
