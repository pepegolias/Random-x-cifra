# Proposta #22: integridade da matriz em DRAM

A reserva DMA do Argon2id standalone ganha uma guarda de 4 KiB em
cada ponta. As guardas têm sentinelas distintas e são verificadas
antes do empréstimo e após cada passe, sem retornar no primeiro
byte divergente. Uma falha não publica resultado: o fluxo de erro
zera matriz e candidatos e devolve a reserva inteira. O tamanho
da reserva é 1 GiB mais três páginas de 4 KiB (duas guardas e a
folga de deslocamento da #21). A reserva física do driver em
produção precisa acomodar esse tamanho além do cache.

Entre passes, após juntar os workers, a cifra mantém cópias
protegidas de duas caudas de faixa, lê as linhas de cache da matriz
em sequência e compara todos os bytes copiados antes de continuar.
As leituras não comandam refresh do controlador DRAM e não
demonstram proteção contra Rowhammer. As sentinelas também não
certificam separação em linhas físicas de DRAM.

O estado de ECC é inferido de todos os DIMMs enumerados por EDAC,
apenas quando seus modos reportam correção explícita. Se o kernel
não confirmar isso, o KDF standalone calcula e confere três vezes
em vez de duas. São execuções completas extras, não alteração de
t_cost ou do formato. Esse modo aumenta o custo e não substitui
ECC. Exija ECC ativo, firmware e hardware qualificados para
custódia e infraestrutura de alta confiabilidade.

Testes cobrem guardas adulteradas e divergência no terceiro
cálculo com matrizes sintéticas. Falta validação de EDAC e falhas
físicas no hardware real.

Referência: [Linux EDAC](https://docs.kernel.org/driver-api/edac.html).
