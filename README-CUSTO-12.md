# Proposta #12: evolução autenticada de verificadores

Este recurso é para **verificadores**, não para arquivos cifrados
RXCIFR15. Não há método para recriptografar um arquivo simplesmente
aplicando Argon2id ao hash do arquivo ou a um verificador de senha.
Os comandos `seal` e `unlock` existentes não foram modificados.

- `cost-init --key credencial --out registro` cria um verificador na
  época da política já provisionada. O arquivo da credencial é entrada
  somente leitura. Use o armazenamento protegido da implantação; não
  coloque a credencial na linha de comando.
- `cost-upgrade --in registro --out novo-registro --passes N` autentica
  o registro com o pepper já provisionado e aplica a camada nova ao
  **digest anterior**, sem pedir a credencial original. Requer época e
  custo maiores. O digest intermediário não é gravado no registro novo.
- `cost-check --in registro --key credencial` autentica metadados
  antes da KDF, aplica todas as camadas e recusa registros abaixo da
  época da política instalada. Com `--target-ms T`, mede o custo da
  própria verificação e sugere, no máximo, subir um passe. Com
  `--upgrade-out caminho-novo` junto, verifica a credencial e só
  publica o novo registro se o custo sugerido e a época subirem. A
  autenticação de registro antigo nesse caminho só vale para migração;
  se ela não for concluída, o comando não retorna sucesso.

A saída é publicada atomicamente num caminho novo, com sincronização
do arquivo e do diretório. O original permanece para recuperação
controlada; o piso de época local impede seu uso normal. A ferramenta
não elimina backups nem fecha acesso a cópias que um atacante já
levou. Não há temporizador de recusa por calendário nem tarefa de
migração automática dos envelopes existentes.

O perfil de memória continua em 1 GiB. Só o número de passes cresce,
até 16, e a cadeia tem até quatro camadas. A expansão de memória
requer requalificar o pool protegido, não baixar o piso existente
para o valor de exemplo do rascunho. A sugestão a partir de medição
é uma regra conservadora, não uma calibração em segundo plano ou
uma promessa de atingir a janela de latência. Nunca reduz parâmetros.

`make -f Makefile.cifra cost-verifier-test` usa autenticação real e
uma KDF sintética para testar a evolução, o replay abaixo do piso,
a recusa de adulteração e os limites. A KDF completa e a latência
no perfil de produção continuam sujeitas a ensaio no host.
