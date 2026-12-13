# Proposta #21: deduplicação de páginas

A reserva DMA do Argon2id e do cache, a memória secreta e as páginas
de cobertura recebem MADV_UNMERGEABLE. O código verifica o retorno e
recusa mapeamentos secretos que relatem a flag de merge. Para kernels
que não implementam os códigos KSM, EINVAL só é aceito se uma página
anônima descartável mostrar a mesma ausência da funcionalidade e a
mesclagem por processo não estiver habilitada. A proteção DONTDUMP e a
reserva DMA R3 continuam obrigatórias. Não alteramos o KSM do host.

A matriz recebe bytes do CSPRNG antes da inicialização Argon2id.
Os dois primeiros blocos de cada faixa ainda são inicializados pelo
H0 e o primeiro passe sobrescreve todos os demais. A matriz standalone
continua na reserva DMA, com início deslocado por um múltiplo aleatório
de 64 entre 64 e 512 bytes. O alocador reserva 4 KiB extras e limpa a
extensão usada, inclusive a ponta deslocada. O cache RandomX mantém
seu alinhamento e recebe o preenchimento inicial onde será sobrescrito.

Nas fronteiras das fatias dependentes de dados, uma escrita sondada
em página pública já residente combina ciclos de CPU e contadores de
fault do thread. Falta grave ou latência alta com fault menor aborta
a operação. Latência sozinha não diagnostica CoW. Isso não detecta
toda deduplicação e não controla a memória de um hipervisor hostil.

O formato e os resultados das derivações não mudam. O custo de
prefill cresce com a matriz; ainda falta medir esse custo e testar no
host DMA real.

Referência: [KSM no kernel Linux](https://docs.kernel.org/admin-guide/mm/ksm.html).
