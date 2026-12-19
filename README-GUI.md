# RandomX-Cifra — interface gráfica Linux

## Abrir

Extraia o pacote em Linux x86-64. Em uma sessão gráfica, execute:

    ./bin/randomx-cifra-gui

A interface requer Python 3 com Tkinter (normalmente o pacote `python3-tk`
em Debian/Ubuntu). Uma VM com acesso apenas por SSH precisa de uma sessão
gráfica para abrir a janela. A CLI continua em `./bin/randomx-cifra`.
Não há servidor web nem serviço local novo instalado pela interface.

O instalador também copia a interface para o diretório bin do prefixo
escolhido. Para instalar as duas variantes, use prefixos diferentes.

## Usar

- **Cifrar:** selecione original, chave, ficha de IV e diário dessa ficha.
  Escolha duas saídas novas, uma para o cifrado e outra para o target.
  Se selecionar um WAV PCM de cobertura, a interface chama o mesmo
  empacotamento WAV da versão de terminal.
- **Abrir / decifrar:** selecione o contêiner RXCIFR ou WAV, a chave, o target e
  um caminho novo para o arquivo recuperado.
- **Ferramentas:** permite consultar metadados .rxc, gerar chave, salt, IV
  central e ficha, gerar autoridade, assinar política e diagnosticar o host.
- **Cancelar** solicita interrupção cooperativa e espera o executável
  terminar. Não mata à força nem encerra o processo ao fechar a janela.

A interface usa o executável ao lado dela, sem shell, e passa caminhos,
não lê o conteúdo da chave, do target ou do original. Não grava histórico
dos caminhos nem o painel de saída. A instalação não habilita R3, TPM ou
logind em hosts onde esses recursos não estejam preparados.
O provisionamento do pepper pelo cofre continua no terminal. Consulte
README-CIFRA.md, TPM-COUNTER.md e README-ENERGIA-17.md. A variante com R3
é candidata e não tem validação de isolamento físico.

Na base reconciliada, as saídas sensíveis (por exemplo, target e recuperado)
precisam estar em um diretório RAMFS privado. A GUI não monta RAMFS nem
contorna a recusa do backend. A escrita nativa agora usa RXCIFR19; a
ficha de IV e o diário devem seguir as orientações de migração do CLI,
sem recriar um diário usado para continuar cifrando.
