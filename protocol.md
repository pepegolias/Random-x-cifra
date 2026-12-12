# Protocolo atual

Especificação normativa: [equações v0.17](equacoes-cifra-v0.17.md), RXCIFR15 (schema 15/suite 5). A v0.16 é histórica. Veja [VALIDACAO.md](VALIDACAO.md) e a [conferência código/equações](AUDITORIA-CODIGO-E-EQUACOES.md).


Novos salts usam contador TPM2 e amostras COARSE/RAW, conforme a adenda #04/#39.R3 nas equações v0.17. A leitura do salt encapsulado não consulta nem incrementa TPM. O layout RXCIFR15 não muda.

## Reserva de IV com observação DMA — 06/12/2026

`seal` passa seu observador de DMA/interrupção ao diário. A espera por `flock` é não bloqueante, com verificação a cada tentativa e pausa de 50 ms. Leitura e append são limitados a blocos de 65536 bytes; cada registro é verificado com observação. O prazo cooperativo é de 30 s. Não há promessa de cancelar uma syscall presa dentro do kernel.

Um IV completamente gravado e sincronizado continua consumido mesmo se a verificação final cancelar a operação. Append parcial não é truncado: o próximo acesso rejeita o diário. Isso preserva o contador sem mudar formato, fórmula de IV, KDF ou autenticação. Ver a seção 7.1 das equações v0.17 e os testes `journal_dma.cpp`. A proposta #38 inteira permanece pendente de R3 e demais critérios explicitamente registrados.
