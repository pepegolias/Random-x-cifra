# Memória e estado de segurança — v11

Linux x86-64: mlock/mlockall, MADV_DONTDUMP, core dumps desativados, pilhas de
trabalho protegidas, limpeza CSPRNG→explicit_bzero com barreira de compilador.
Retornos são verificados; falhas abortam. Falha fatal de limpeza ainda tenta
zeros e termina com código 74. Não há opção de desligar essas proteções.

Vetores, buffers grandes, matriz Argon2id, cache RandomX e alocações
OpenSSL/libcurl usam alocador protegido. Build: -fstack-protector-strong,
-fcf-protection=full e pilha não executável. Temporários pequenos continuam
nas pilhas protegidas; não há promessa de ausência de cópias no kernel.

## KDK e fragmentação

Argon2id produz KDK; HKDF-Expand com HMAC-BLAKE2b-512 produz DEK e K_MAC com
contextos distintos. KDK é apagada imediatamente após as expansões, inclusive
em exceção; DEK é apagada após o schedule. DEK não entra em Argon2id.

K, pepper ativo, KDK, DEK, K_MAC, round keys e máscaras usam shares XOR em
alocações separadas. Assembly consome a recomposição em registradores. Isso
não mascara integralmente os estados Argon2id/BlaMka/VM; eles existem em RAM
protegida e o kernel pode salvar registradores. Ler ambas as shares recupera
o segredo. Limpeza aleatório→zeros é obrigatória, sem alegação de resistência
demonstrada a toda aquisição física/remanência de DRAM.

## Pool e fila

Cada operação admitida pré-aloca 1 GiB, reutilizado sequencialmente por todas
as matrizes, com limpeza ao devolver cada empréstimo. O cache RandomX de
256 MiB fica separado. Orçamento: 2 GiB com margem para cache/arquivos/threads.
Uma operação por processo e flock por UID; arquivo 0600 validado contra
symlink, dono/tipo incorreto e hard links.

Fila local de até 64 esperas, prazo de 60 s e polling CSPRNG de 250–281 ms.
Ocupação ou pressão temporária de RAM/cgroup mantém a requisição esperando;
MEMLOCK/teto insuficiente ou cgroup ausente causa recusa. Considera RAM
disponível e 70% da RAM física e dos memory.max/memory.high visíveis,
incluindo ancestrais. Jitter não uniformiza o protocolo inteiro.

Requer cgroup v2 e ao menos 2 GiB de MEMLOCK. --security-check tenta bucket e
cache simultâneos. Instalador não altera limites/capacidades. Outros UIDs,
namespaces e processos podem consumir RAM depois; não há garantia contra OOM.

## Pepper, política e limites

Pepper estático de 32 bytes é recebido por pipe/socket e mantido no keyring
Linux por UID, sem arquivo/env/argv/log. Cabe ao operador assegurar CSPRNG,
cofre separado, backup e transporte confiável; o programa não comprova essas
propriedades externas. Keyring não é HSM e processos do mesmo UID podem lê-lo.
Não há driver PKCS#11, TPM/NV counter ou consenso distribuído. Perder pepper
impede recuperação; perder/reverter keyring remove a continuidade da política.
Reprovisione só a política vigente; rollback do host exige estado externo.

Igualdade percorre todos os bytes e só desvia conforme tamanho público. Target
e tag são ambos comparados antes da decisão. Formato/política são recusados
cedo: mensagem genérica não implica tempo indistinguível.

Chamadores C++ devem inicializar rxsecure::require, usar rxsecure::Thread e
Access, apagar seus buffers ao terminar. A biblioteca não destrói entradas
const nem plaintext que acabou de devolver. Arquivos/backups, kernel,
hipervisor e root ficam fora da proteção de páginas. Cifra experimental.
