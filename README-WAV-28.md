# Proposta #28: envelope experimental para WAV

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
