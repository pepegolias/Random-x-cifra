# Contador TPM2 — candidata 15.1.0 / proposta #04

O backend Linux usa TPM2_NV_ReadPublic, TPM2_NV_Read e TPM2_NV_Increment
diretamente no dispositivo local /dev/tpmrm0 (ou /dev/tpm0 se o primeiro
nao existir). Nao executa comandos recebidos por e-mail nem provisiona,
apaga, redefine ou limpa indices/hierarquias TPM automaticamente.

## Perfil de implantacao suportado

Um administrador do dispositivo deve disponibilizar um indice TPM2 NV
dedicado, previamente inicializado, com tipo COUNTER, tamanho 8, Name SHA-256,
AUTHREAD e AUTHWRITE, sem ORDERLY. O perfil usa autorizacao vazia do indice;
o acesso ao dispositivo deve ser restrito pelo sistema operacional. A
hierarquia que controla definicao/exclusao e o reset do TPM deve permanecer
sob controle administrativo. Nao e um perfil de sessao HMAC/PCR nem fornece
atestacao remota ou protecao contra kernel/administrador comprometido.
Perfis existentes com autorizacao nao vazia sao recusados, nao alterados.

Configure RXC_TPM_NV_INDEX como hexadecimal 0x seguido de oito digitos e
RXC_TPM_NV_NAME como os 68 digitos hexadecimais do Name completo (000b e
digest SHA-256) do indice ja inicializado. Ambos sao metadados publicos,
nao senhas. Obtenha-os por administracao confiavel do TPM. Nao copie o Name
das fixtures de teste. Nao ha indice padrao nem descoberta seguida de escrita
automatica: isso evita incrementar um contador alheio por engano.

O backend confere o indice, tipo, tamanho, atributos, Name fixado e digest
da area publica. Sob bloqueio consultivo exclusivo do dispositivo, le o
valor inicial, incrementa uma vez, le novamente e exige incremento exato
de uma unidade. Reconfere a area publica ao final. Concorrencia externa,
erro de autorizacao, overflow, resposta truncada/malformada ou falha de I/O
impedem liberar o valor. Incrementos ambiguos nao sao repetidos: um valor
pode ser consumido sem que a cifragem termine, o que e aceitavel. O limite
de espera por resposta e de cinco segundos para a sequencia; o driver/kernel
continua pertencendo a base confiavel e pode ter seus proprios limites de I/O.

O contador e seu Name entram no material de derivacao do salt, apos os
campos existentes, em dominio RXC/TPM-NV/v1. Geracao de salt e novas
cifragens exigem esse perfil. A abertura usa o salt armazenado e protegido
no envelope e nao incrementa o TPM. O formato RXCIFR15 e os custos de KDF
permanecem iguais. Os pacotes anteriores foram preservados.

O contador adiciona estado monotonicamente crescente por dispositivo;
nao e entropia aleatoria, identidade global do dispositivo nem garantia
isolada de anti-rollback do arquivo. A aleatoriedade OS e remota existente
e mantida. O protocolo de autorizacao vazia assume dispositivo/kernel local
confiavel; o pinning do Name protege a configuracao do indice, nao autentica
criptograficamente um TPM remoto ou virtualizado contra seu administrador.

## Validacao

make -f Makefile.cifra hardware-counter-test executa fixtures de protocolo,
sem emular garantias fisicas. A suite security-v11-tests nos grupos salt e
salt-wrap utiliza dublês identificados apenas no executavel de teste.
Nao existe opcao de bypass de TPM na CLI de producao.

Validacao em TPM real ainda pendente: este ambiente nao expoe /dev/tpm0
ou /dev/tpmrm0. Tambem estao pendentes testes entre processos, reinicializacao
e persistencia fisica no equipamento de destino. O roundtrip completo
continua dependendo do MEMLOCK de producao. Esses limites nao impediram
implementar e compilar o backend.

A alternativa timenumbers autorizada pelo usuario nao foi adotada, porque
foi possivel implementar suporte a contador real. Nenhuma consulta foi feita
a esse servico nesta implementacao.

Referencia de protocolo: TCG TPM 2.0 Library, Partes 1–3,
https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification
(consultada em 20/10/2026). As constantes NV_Increment=0x134,
NV_Read=0x14e, NV_ReadPublic=0x169 e o reconhecimento da sessao de senha
seguem esse protocolo; respostas de teste nao equivalem a homologacao.
