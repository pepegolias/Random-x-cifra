# Proposta #29 — perfil experimental gpu-stream29

`randomx-cifra seal --kdf-profile gpu-stream29` seleciona a extensão
autenticada para **arquivos novos**. O leitor atualizado detecta o perfil
automaticamente, incluindo quando o contêiner foi transportado em WAV. O padrão de escrita desta linha é RXCIFR17.
A extensão não altera as equações sem o bit 62; binários antigos
não abrem o novo perfil. As equações, a seleção dos índices, o domínio
de hash, as condições de admissão e o bit no cabeçalho estão em
[equacoes-cifra-v0.17.md](equacoes-cifra-v0.17.md).

Após a matriz Argon2id e antes de seu descarte, o perfil usa 16.384
leituras serialmente dependentes de blocos de 1 KiB, ligando a cadeia
à saída. Não é uma mudança padronizada do Argon2id. Sem medições e
criptoanálise independentes, não se afirma que o perfil bloqueia GPUs,
que impõe um custo específico, nem que evita estratégias de recomputação.
As fixtures exercitam a matemática e a autenticação do identificador,
não o desempenho de plataformas de produção.
