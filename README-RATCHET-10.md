# Proposta #10: ratchet de sessão sem apagar a recuperação de arquivos

A biblioteca oferece `SessionRatchet` para uma direção de uma sessão em
memória. Por padrão exige renovação a cada 1024 pacotes; as duas pontas
precisam concordar com esse intervalo. O envio/recebimento está separado
por papel. Cada direção usa o próprio estado e o mesmo identificador
aleatório autenticado da sessão, mas um octeto de direção distinto.

- Use `new_session_id()` no início; nunca reutilize o identificador com
  as mesmas entradas após encerrar, falhar ou reiniciar. Distribua os
  parâmetros num canal já autenticado. `session_argon2_root()` consome
  uma entrada secreta compartilhada e chama o perfil completo de
  Argon2id, com salt vinculado ao identificador e contador. O chamador
  deve fornecer alta entropia; verificar o tamanho não prova entropia.
- `seal()` consome um passo por pacote, com AES-256-GCM e metadados de
  sessão autenticados. Ninguém recebe a chave bruta de pacote pela API.
  Falha depois da reserva encerra a sessão. `open()` aceita apenas o
  próximo contador e não altera o estado em caso de autenticação
  inválida. Não há armazenamento de chaves puladas ou sessão
  retomável depois de reinício.
- A renovação requer duas pontas sincronizadas e nova entropia secreta
  compartilhada e autenticada, **independente da cadeia antiga**. Uma
  ponta gerar entropia local sozinha não renova a outra; enviar o
  segredo novo sob uma chave já comprometida não cura a sessão.
  `refresh()` consome a nova raiz Argon2id e não reinicia o contador.
  A troca autenticada de quatro mensagens está descrita abaixo.

Um estado atual não revela estados anteriores pela cadeia por si só
se raízes antigas e a entrada de inicialização foram descartadas.
O estado atual permite avançar até entrar entropia nova que o
adversário não conhece.

Os comandos `seal` e `unlock` dos arquivos RXCIFR15 continuam com a
recuperação atual. Uma tag unidirecional não substitui uma chave de
decifração. O patch não destrói chaves de arquivo nem transforma
arquivos existentes em dados irrecuperáveis.

`make -f Makefile.cifra session-ratchet-test` cobre vetor independente
HMAC/GCM, adulteração, repetição, direções, renovação e erro de envio.
Usa HMAC/AES reais e dublês de Argon2id, DMA e travamento para testar o
protocolo sem o hardware qualificado. Exercita a troca com X25519 e Ed25519 reais, mas não executa a
KDF no perfil físico de produção nem provisiona chaves reais.

## Renovação autenticada entre duas pontas

Veja a [formalização do transcrito e da instalação da raiz](EQUACOES-RECONCILIACAO.md).

Provisione, por canal confiável independente, a chave pública Ed25519 de
cada ponta na outra. A chave de identidade não é a raiz antiga e nunca
deve vir do próprio transporte da renovação. Use
`session_refresh_identity()` para extrair a chave pública de uma semente
Ed25519 de 32 bytes mantida em `rxsecure::Split`.

Na fronteira de renovação, com ambas as pontas no mesmo contador:

1. Envio: `begin_authenticated_refresh(seed_envio, pub_recepcao)`;
   envie a oferta de 96 bytes.
2. Recepção: `answer_authenticated_refresh(oferta, seed_recepcao, pub_envio)`;
   devolva a resposta de 128 bytes.
3. Envio: `confirm_authenticated_refresh(resposta)`; envie a confirmação de
   32 bytes. A nova raiz está preparada, mas ainda não foi instalada.
4. Recepção: `accept_authenticated_refresh(confirmacao)`; essa função
   instala a raiz e devolve o reconhecimento de 32 bytes. Envio:
   `finish_authenticated_refresh(reconhecimento)`; só então volte a enviar
   pacotes de dados.

A troca usa X25519 efêmero das duas pontas com assinaturas Ed25519 sobre o
transcrito (sessão, direção, intervalo, contador, papéis, identidades
conhecidas e chaves temporárias). HKDF-SHA-512 deriva material para o
Argon2id e provas distintas para cada etapa. Nenhum segredo é enviado;
o código rejeita confirmações refletidas, repetidas ou fora de ordem.
A entrada antiga não autentica a renovação: conhecer a raiz da sessão não
permite forjar identidades nem calcular o novo segredo. Não se recupera de
um comprometimento que inclua as chaves de identidade ou controle contínuo
do processo.

O chamador fornece o transporte ordenado e confiável e envia apenas blobs
do tamanho exato. Não descarte nem reexecute fases para improvisar uma
retransmissão. Se houver interrupção definitiva (inclusive perda do
reconhecimento final), feche **ambas** as pontas e inicie com novo
identificador autenticado. A API antiga `refresh()` só é para integração
com troca externa já devidamente autenticada; não pode intervir em troca
interna em curso. O protocolo é unidirecional e não é Signal/Double Ratchet.

Referências das primitivas: [X25519 (RFC 7748)](https://www.rfc-editor.org/rfc/rfc7748.html),
[Ed25519 (RFC 8032)](https://www.rfc-editor.org/rfc/rfc8032.html) e
[HKDF (RFC 5869)](https://www.rfc-editor.org/rfc/rfc5869.html).
