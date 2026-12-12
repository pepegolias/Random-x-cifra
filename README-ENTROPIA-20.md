# Proposta #20: saúde da geração de salt

No salt principal do arquivo, o CLI mantém o CSPRNG do kernel e a
fonte de silício. Antes da reserva TPM, verifica repetição de blocos
brutos de 16 bytes em cada fonte e contra o último bloco visto no
processo. A etapa final condiciona o transcript com BLAKE2b usando
um domínio público e junta 32 diferenças de tempo observadas ao
ceder a CPU. Jitter de escalonamento é suplementar, não uma fonte
com independência ou quantidade de entropia comprovadas. Salts
gerados permanecem com 1280 bytes; os arquivos já cifrados não mudam.

O candidato completo passa por frequência de bits, número e
comprimento de corridas e poker de nibbles. Para dois candidatos
consecutivos no mesmo processo, o limite binomial bicaudal p < 0,001
é desvio de pelo menos 167 bits em 10.240. Um desvio pode acontecer
mesmo com uma fonte saudável. Falha de saúde recusa a operação,
zera o salt anterior e bloqueia novas gerações até encerrar o
processo. Não persiste o salt para comparar processos diferentes
e não tenta alterar ou reinicializar o gerador do kernel.

Isso é detecção de falhas grosseiras, não certificação FIPS nem
prova de que todos os vieses sutis foram corrigidos. O condicionador
não cria entropia e o domínio fixo não é chave secreta adicional.
Os perfis legados e os geradores auxiliares de credenciais não
mudam de formato.

Referência: [NIST SP 800-90B](https://csrc.nist.gov/pubs/sp/800/90/b/final).
