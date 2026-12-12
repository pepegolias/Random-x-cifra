# Proposta #28: pacote explícito com tamanho aproximado

A alternativa implementada protege o comprimento exato do
arquivo interno, sem disfarçar o pacote como mídia. A assinatura
pública RXPAD001 identifica o formato. Não há perfil falso de
MP4/JPEG, ajuste de qui-quadrado nem promessa de passar por
classificadores forenses ou DPI.

pad-pack recebe um contêiner RXCIFR15/16/17 estruturalmente válido
e uma chave independente de 32 bytes aleatórios. Cifra comprimento
e arquivo juntos, completa o pacote com bytes aleatórios e
autentica cabeçalho e ciphertext. O tamanho visível é arredondado
a buckets de 1 MiB; --bucket-mib permite escolher um bucket
maior. O limite atual é 64 MiB de payload do pacote, incluindo o
comprimento de 8 bytes. O formato não altera o arquivo interno.

pad-unpack usa a mesma chave de 32 bytes. Verifica a tag antes
de decifrar e publica apenas um arquivo cifrado estruturalmente
válido para um caminho novo. Testes cobrem retorno byte a byte,
tamanho em buckets, chave errada e adulteração. O pacote não
esconde a existência de criptografia nem garante tráfego
indistinguível.
