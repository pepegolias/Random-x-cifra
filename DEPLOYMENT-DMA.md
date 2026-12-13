# Variante sem R3: limite da proteção DMA

A `main` reconcilia as propostas da cifra, mas **não** instala nem usa
reserva física R3. O pool Argon2id e o cache RandomX usam somente o
alocador protegido secretmem, sem fallback comum. O monitor e a admissão
das políticas observáveis de DMA continuam no caminho. Esses mecanismos
não provam exclusão física de DMA.

A implementação de R3 e suas guardas de kernel são mantidas à parte em
[Chatgpt-burro-fdp](https://github.com/pedrotavaresbj42-gif/Chatgpt-burro-fdp).
Não habilite a variante com R3 alterando flags desta versão. Considere
o mesmo protocolo de arquivos apenas quando as versões do formato
forem suportadas, sem confundir compatibilidade de formato com
admissão do host.
