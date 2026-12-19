# Protocolo atual

Para novos arquivos sem R3: [RXCIFR19, equações v0.19](equacoes-cifra-v0.19.md) sobre a [base reconciliada](EQUACOES-RECONCILIACAO.md). RXCIFR15/16/17/18 conservam seus caminhos históricos de leitura. Leia VALIDACAO.md.


Adenda 15.1.0: geracao de novos salts requer contador TPM2 conforme TPM-COUNTER.md e equacoes-cifra-v0.17.md. A leitura do salt encapsulado nao incrementa TPM. Layout RXCIFR15 preservado.

## Reserva de IV com observação DMA — 06/12/2026

`seal` passa seu observador de DMA/interrupção ao diário. A espera por `flock` é não bloqueante, com verificação a cada tentativa e pausa de 50 ms. Leitura e append são limitados a blocos de 65536 bytes; cada registro é verificado com observação. O prazo cooperativo é de 30 s. Não há promessa de cancelar uma syscall presa dentro do kernel.

Um IV completamente gravado e sincronizado continua consumido mesmo se a verificação final cancelar a operação. Append parcial não é truncado: o próximo acesso rejeita o diário. Isso preserva o contador sem mudar formato, fórmula de IV, KDF ou autenticação. Ver a seção 7.1 das equações v0.17 e os testes `journal_dma.cpp`. A proposta #38 inteira permanece pendente de R3 e demais critérios explicitamente registrados.
