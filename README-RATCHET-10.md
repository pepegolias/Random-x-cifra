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
  O transporte e a troca autenticada são responsabilidade do chamador.

Um estado atual não revela estados anteriores pela cadeia por si só
se raízes antigas e a entrada de inicialização foram descartadas.
O estado atual permite avançar até entrar entropia nova que o
adversário não conhece. Não há camada Diffie–Hellman, caixa de chaves
puladas ou protocolo Signal embutido; isso **não** é o Double Ratchet
completo. Consulte a [especificação de Double Ratchet](https://signal.org/docs/specifications/doubleratchet/).

Os comandos `seal` e `unlock` dos arquivos RXCIFR15 continuam com a
recuperação atual. Uma tag unidirecional não substitui uma chave de
decifração. O patch não destrói chaves de arquivo nem transforma
arquivos existentes em dados irrecuperáveis.

`make -f Makefile.cifra session-ratchet-test` cobre vetor independente
HMAC/GCM, adulteração, repetição, direções, renovação e erro de envio.
Usa HMAC/AES reais e dublês de Argon2id, DMA e travamento para testar o
protocolo sem o hardware qualificado. O teste não valida a cerimônia de
troca de segredos nem executa a KDF no perfil físico de produção.
