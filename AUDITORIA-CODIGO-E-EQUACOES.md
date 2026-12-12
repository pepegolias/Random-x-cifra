# Correspondência entre código e equações

Escopo da conferência: linha RXCIFR15 da main em f9bc7835, o envelope
WAV do PR #1 em 3d40d099 e, separadamente, a ponta reconciliada
d93b4fc4. Esses são ramos diferentes. O inventário de branches é
orientativo, não uma revisão linha por linha de todas as propostas
históricas nem certificação criptográfica.

| Item | Código que dá a evidência | Resultado na main |
|---|---|---|
| S-box AES no SubWord | cifra/cifra.cpp: sbox e Cipher::Cipher | A inversão em GF(2^8), as rotações e o XOR 0x63 correspondem à seção 6. O gráfico mostra todos os 256 bytes. |
| BlaMka | cifra/primitives.cpp: permute1024; src/blake2/blamka-round-ref.h; src/argon2id_fill.c | Soma mais o dobro do produto dos 32 bits baixos, reduzida a 64 bits. O gráfico varia a com b fixo e projeta só o byte alto. |
| Rodada Feistel | cifra/cifra.cpp: Cipher::encrypt, Cipher::decrypt e ronda de compressão | A troca e o XOR em 320 rodadas correspondem à seção 6. O F(R)=10 do gráfico é fictício, não uma saída medida da cifra. |
| IV efetivo e contador CTR | cifra/cifra.cpp: message_iv e ctr | XOR com BE32(q) nos quatro bytes finais e adição big-endian com carry nos 1.024 bytes, antes do primeiro XOR. O gráfico usa módulo 16 só para ilustrar a volta. |
| Fluxo feed-forward e cauda | cifra/cifra.cpp: Cipher::stream e ctr | A saída da Feistel é combinada com R por XOR, e CTR usa somente o prefixo necessário na cauda. O gráfico usa uma máscara fixa sintética e não representa a camada GCM. |
| #03 e #06 | cifra/aead.cpp; cifra/cifra.cpp; cifra/security.cpp; src/argon2id_hash.cpp | A especificação já descreve chaves derivadas separadamente, AES-GCM com AAD do cabeçalho e o perfil autenticado de Argon2id. Não foi repetido o fluxo integral. |
| #04 e #39.R3 | cifra/salt.cpp, cifra/salt_clock.cpp, cifra/hardware_counter.cpp | A equação do salt estava incompleta: omitia o domínio e os dois pares COARSE/RAW presentes no código. Equação e codificação corrigidas; proteção do salt e layout não mudaram. |
| #05 | src/argon2id_hash.cpp, src/cpu_hardening.cpp | A transição após o slice 1 do passe 0, afinidade e flush já têm descrição. Isso não demonstra isolamento físico ou ausência de canais laterais. |
| #41.R1 | src/direct_syscalls.c, src/direct_syscall_raw.c, src/secure_memory.c, cifra/main.cpp | Adicionadas a função de normalização do retorno bruto e a condição NO_NEW_PRIVS. Não confundir com os filtros de workers de outro ramo. |
| #34/#38 | src/secure_memory.c, src/memory_pool.cpp, src/platform_dma.cpp, cifra/iv_journal.hpp | Há equações e contratos operacionais para as partes observadas na main. A exclusão física de DMA (#38.R3) não foi demonstrada por esses predicados; nenhum requisito parcial foi promovido. |
| #28 (só no PR #1) | cifra/wav_envelope.cpp e integração em cifra/main.cpp | Complementada com especificação de capacidade, ordem dos pares, formato autenticado e prova de preservação do histograma alinhado. O ramo de padding explícito não é esta implementação. |

A regressão direcionada salt-clock-test verificou 63 casos, incluindo
vetores determinísticos, leitura de relógios e rejeições. TPM nas
fixtures é simulado. Não substitui validação física, medidas de entropia
ou o teste de ponta a ponta da #28, que permanece adiado.

A ponta reconciliada tem transcritos próprios para salt v3, tempo assinado,
renovação autenticada, atestação SNP e outros itens. Fórmulas e requisitos
desses ramos não devem ser copiados como se estivessem na main.
