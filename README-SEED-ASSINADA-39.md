# Seed assinada da #39 no caminho de VM

A seed de 32 bytes entra como **uma contribuição extra para cada novo
sal**. Ela é misturada com um separador de domínio, os 64 bytes do
CSPRNG local, o VMGenID, a contribuição TPM2 e os demais campos já
usados. Não substitui o CSPRNG local, não altera os 1.280 bytes de
saída e não é necessária para abrir arquivos existentes. A assinatura
Ed25519 comprova origem e vínculo com a chamada, não a qualidade da
entropia por si só.

## Ativação e confiança

- Na ponta reconciliada, o caminho VM exige o pin Ed25519 do host
  em /etc/randomx-cifra/seed-ed25519.pub (32 bytes, dono root, sem
  escrita para grupo/outros), além do VMGenID válido. Pin ausente,
  serviço indisponível, falha de assinatura ou mudança de geração
  recusam a operação: não há fallback local. No caminho nativo não
  há consulta ao assinador.
- A conexão é apenas pelo socket Unix `/run/randomx-cifra/seed.sock`,
  ligado a um processo root de confiança. O supervisor local liga esse
  socket a um canal autenticado e privado para o assinador **fora** do
  domínio de snapshot do convidado. Use diretórios controlados pelo
  administrador. Não confie em um identificador fornecido pelo guest
  para configurar a identidade esperada do assinador.
- O utilitário `tools/signed-seed-host.py` é o assinador de referência.
  A implantação passa um descritor de stream conectado (`--fd`), uma
  chave Ed25519 PEM protegida **somente no host** (`--key`) e o VMGenID
  atual fornecido pelo hipervisor (`--generation`, 32 caracteres
  hexadecimais). O supervisor deve acompanhá-lo a cada restauração;
  nunca mantenha um worker autorizado com ID de geração antigo. O
  utilitário depende de Python e `cryptography` e usa o CSPRNG do host.
- A chave pública pode ser extraída no host com
  `key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)` usando
  `cryptography.hazmat.primitives.serialization`. Instale só a chave
  pública no guest. O relay e as chaves não são configurados pelo patch.

## Protocolo v1 (bytes, sem separadores)

Pedido (56): literal ASCII RXSREQ01, VMGenID de 16 bytes e
desafio de 32 bytes. O desafio é BLAKE2b-256 do domínio de desafio
com NUL, VMGenID, CSPRNG local, amostra da CPU e os dois TSC em LE64,
conforme a [equação v3](EQUACOES-RECONCILIACAO.md#salt-v3-vigente-04-13-20-31-e-39).
O assinador só recebe o digest, não os materiais brutos.

Resposta (152): literal ASCII `RXSRSP01`, os mesmos 16 bytes de VMGenID
e 32 bytes de desafio, seed de 32 bytes, assinatura Ed25519 de 64 bytes
sobre os primeiros 88 bytes. O assinador encerra sua metade de escrita
depois de uma resposta. Truncamento, bytes extras e timeout são erros.
Nem o CSPRNG de 64 bytes usado para sal, nem chave, pepper, texto ou dados
do TPM são enviados ao assinador. A seed não é registrada ou armazenada
em disco. O ID é relido depois da resposta antes de avançar para o TPM.

## Validação e limites

- `make -f Makefile.cifra all signed-seed-test signed-seed-host-test`:
  compilação, Ed25519 real sobre socket local, recusa de replay, outra
  geração, chave errada, adulteração, timeout e interoperabilidade entre
  assinador e cliente.
- `salt-clock-test`, `instance-entropy-test` e grupo `all` de
  `security-v11-tests` passaram com as respectivas fixtures.
- Não foi implantado um relay nem executada uma restauração de microVM
  real. Não tire snapshots com operações criptográficas em andamento.
  O fluxo não substitui a proteção DMA da #38.
