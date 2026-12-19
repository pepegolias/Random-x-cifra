# Proposta #39: primeira etapa, sal e geração da VM

Base: branch `review38-host-enrollment`, commit
`95f0b395ae34587b5f611f656ccdc5eecf2ce259799d22c51df0bb70de0bc8f7`.

## Mudança

- Para cada novo sal, a aplicação lê 64 bytes diretamente do CSPRNG do
  kernel via `getrandom(..., 0)`, que espera a inicialização do gerador.
  Não mantém PRNG global ou semente de usuário. Leituras curtas e EINTR
  são tratadas; erros e retorno vazio impedem a derivação.
- O patch de Linux 6.12 para o driver **ACPI** VMGenID expõe, em
  `/sys/firmware/rxc_vmgenid_v1`, o ID do hipervisor. A leitura consulta
  a geração atual mesmo com a notificação pendente, e a primeira geração
  ou uma mudança é enviada ao CSPRNG do Linux antes de devolver o ID.
  Duas leituras inconsistentes, valores reservados e mais de uma fonte
  tornam o exportador indisponível para a aplicação.
- A aplicação mistura o ID como dado público e o confere antes da coleta,
  após o CSPRNG e antes de devolver o sal. Um convidado detectado sem uma
  fonte válida é recusado. Depois de `fork()`, o filho continua obrigado
  a fazer `exec()` antes de usar a proteção de memória e gerar um sal.
- O layout de derivação de novos sais usa domínio v2, um byte de classe
  (nativo/VM), 16 bytes do identificador (zeros apenas no caso nativo) e
  64 bytes do CSPRNG. TPM2 NV, contexto, amostras de relógio, tamanhos de
  Argon2id e o formato autenticado RXCIFR15 permanecem. O desbloqueio usa
  o sal armazenado, não recalcula o algoritmo usado na geração.
- Os relógios continuam como diversificação que não recebe crédito de
  entropia. O VMGenID também não é segredo nem substitui o CSPRNG.

## Validação executada

- `make -f Makefile.cifra all`.
- `instance-entropy-test`: 106 verificações com substituições no
  executável de teste para origem do ID, validação, limites de leitura e
  flags do CSPRNG. Nenhuma origem de teste é ligada no binário de produção.
- `salt-clock-test`: 73 verificações, incluindo vetor independente,
  ID distinto sob os mesmos demais dados, mudança de geração, erro de
  fonte e recusa real do processo filho antes de acessar RNG ou TPM.
- `platform-dma-test`, `dma-reservation-test` e grupo `all` do
  `security-v11-tests` passaram. Para o kernel, compilou
  `drivers/virt/vmgenid.o` com `CONFIG_VMGENID=y` no Linux 6.12 x86-64.
  Não houve boot do kernel modificado.

## Em aberto

- Validar em hipervisor real que publique um VMGenID novo antes de retomar
  vCPUs. Não assumir suporte só porque a plataforma roda Firecracker,
  contêineres ou serviços serverless; CPUID pode ocultar virtualização.
- A primeira etapa não protege um snapshot tirado no meio de uma
  operação ativa depois da última checagem. Suspenda o serviço e drene
  operações antes de tirar snapshots; não use o candidato para alegar
  proteção contra restauração irrestrita.
- A #38 continua exigindo a sua proteção DMA. O backend nativo atual
  ainda não admite um guest, mesmo com VMGenID. Não foi criado fallback.
- A [fonte opcional de sementes assinadas](README-SEED-ASSINADA-39.md)
  está integrada ao código. Falta instalar o assinador, o relay e a chave
  pública na implantação real. Não há calibração de entropia de arranque
  por timestamps.
