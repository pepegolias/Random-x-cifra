# Proposta #31: barreira temporal e tempo de rede autenticado

`seal`, `unlock`, `saltgen` e `cost-check` usam a barreira sem
opção de desligar no CLI. O contador de época é reservado no TPM NV já
provisionado. Antes de liberar a reserva, o registro protegido precisa
corresponder exatamente ao hardware, o TPM precisa avançar em um, e a
nova entrada precisa chegar a disco com `fsync`. Uma divergência,
entrada truncada, autenticação incorreta ou incremento ambíguo impede
prosseguir. A cifra não apaga nem reinicia estado para recuperar erros.

O novo diário RXTPM031 cifra e autentica cada entrada com AES-256-GCM,
chave derivada separadamente do pepper do dispositivo, nonce aleatório,
e vincula o nome NV e a posição da entrada ao tag. O caminho continua
sendo `RXC_TPM_COUNTER_STATE`. A proteção pressupõe que o pepper, o
TPM, o binário e o cadastro são confiáveis. Não prova que um host com
root ou controle físico de todos esses componentes seja honesto. O TPM
ainda usa a interface de autorização NV já provisionada; não é uma
atestação autenticada do canal OS/TPM. Crash entre o incremento e o
`fsync` pode exigir recuperação autorizada; não recadastre para contornar
uma suspeita de rollback.

## Migração explícita do diário

1. Pare todos os processos que usam o diário anterior e preserve-o.
2. Use o mesmo TPM, nome NV, índice e pepper provisionados. Aponte
   `RXC_TPM_COUNTER_STATE` para um **novo** caminho absoluto protegido.
3. Rode `salt-enroll-counter --previous /caminho/absoluto/do/RXTPM013`.
   A ferramenta confere a cauda anterior com o TPM e não sobrescreve
   nenhum dos arquivos. Para cadastro inicial de um TPM novo, omita
   `--previous`. Não continue usando o diário antigo depois da migração.

A barreira calcula e verifica uma prova no estilo Wesolowski sobre
2^20 quadraturas sequenciais módulo RSA-2048. O desafio é novo por
tentativa e deriva de aleatoriedade local e da identidade/época TPM.
O resultado e a época entram no salt Argon2id de novas gravações,
antes do envelopamento autenticado. Na leitura, o trabalho da tentativa
usa um desafio novo, mas a derivação consome o salt originalmente
gravado: o formato e a leitura de arquivos RXCIFR15/16/17 não mudam.
A validade da prova não certifica dois segundos físicos, não limita
tentativas em máquinas distintas e não impede um cliente adulterado
de ignorar a barreira. A garantia é um custo sequencial no cliente
íntegro, sob as hipóteses do grupo RSA; não é um serviço global de cotas.

## Operações HTTPS

Configure `RXC_ROUGHTIME_1`, `RXC_ROUGHTIME_2` e `RXC_ROUGHTIME_3`,
cada uma no formato `IP,porta,chave-publica-Ed25519-em-64-digitos-hex`.
Use três operadores realmente independentes, com IPs e chaves
distintos, verificados fora deste canal. Nenhuma chave ou servidor é
embutido. O perfil usa UDP do RFC 10049 (versão 1), uma consulta por
servidor por operação, nonces novos, delegações e assinaturas Ed25519 e
provas de inclusão Merkle. Os três intervalos validados precisam se
sobrepor. O relógio civil local não participa da checagem de validade
do certificado no cliente HTTPS da API de entropia. O relógio monotônico
bruto apenas delimita transporte e amplia a incerteza da amostra.
TLS mantém a validação de cadeia e nome; não há fallback para RTC,
proxy ou resposta Roughtime não assinada. Operações em host nativo que não usam a rede nem validam credenciais
com validade civil não iniciam consultas UDP. O SEV-SNP, mesmo quando
a operação em si é local, usa o intervalo assinado dos três servidores
para a política e a VCEK. Ausência de acordo ou validade insuficiente
recusa a operação, sem fallback para o RTC. Use `--roughtime-check`
para diagnóstico. Contadores TPM, épocas assinadas e esperas monotônicas
continuam independentes do UTC. As amostras locais do salt legado são
apenas diversificação, não fonte de validade civil.

Testes: `make -f Makefile.cifra time-guard-test hardware-counter-test salt-clock-test`.
A suíte cobre a prova, os vetores de tempo e o diário com TPM
simulado. Qualifique separadamente TPM real, três servidores RFC 10049,
a pilha TLS de produção e o tempo de execução no hardware alvo.

Referência do protocolo de rede: [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049.html).
