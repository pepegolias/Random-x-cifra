# RandomX-Cifra: interface gráfica Linux

## Abrir

Use Linux x86-64 com sessão gráfica, Python 3 e Tkinter (pacote
`python3-tk` em Debian/Ubuntu). O pacote e o instalador deixam a interface
junto do executável nativo:

    ./bin/randomx-cifra-gui

Em um clone, compile a CLI com `make -f Makefile.cifra` e inicie com
`./tools/randomx-cifra-gui`. A instalação CMake também coloca os dois
programas no diretório de binários. Não há servidor web ou serviço novo.
A interface mostra a revisão devolvida pelo executável, não por uma
constante da GUI.

## Cifrar ou abrir

- Selecione **uma chave completa** ou **as cotas de um mesmo lote**, nunca
  as duas opções. A CLI valida e reconstrói as cotas. A GUI não lê o conteúdo
  das chaves, do texto puro, do target nem das cotas.
- Ao cifrar, selecione a ficha de IV e **reutilize o mesmo diário** daquela ficha.
  WAV PCM de cobertura, salt já gerado e desafio são opcionais. Selecionar
  WAV usa o empacotamento nativo, não um conversor externo.
- O CLI atual grava RXCIFR19. Para cifrar, os nonces públicos vêm pela rede,
  mesmo quando um arquivo de salt foi selecionado. A GUI não consulta a API.
  Ao abrir, a CLI lê os nonces do arquivo e não consulta essa API.
- As telas expõem o modo portátil do CLI para cifra e abertura. A tela de cifra
  também expõe o perfil `gpu-stream29` como opção experimental; o padrão
  permanece o do executável.
- Abra o contêiner RXCIFR15–19 ou o WAV compatível usando o target correspondente.
  Escolha novas saídas. **Target, chaves e texto recuperado devem ir para um
  RAMFS privado**, conforme o comando. A GUI não monta o RAMFS, não escreve
  automaticamente o target ao lado do original e não contorna recusas do CLI.
- **Cancelar** solicita interrupção cooperativa e aguarda o processo terminar.
  Para fechar a janela durante uma operação, é preciso cancelar e aguardar.

## Ferramentas

- **Chaves e IV:** gerar e dividir chave, gerar salt ou IV central, derivar ficha,
  migrar diário legado sem recriar um diário em uso.
- **Arquivos e transporte:** metadados .rxc ainda não autenticados, pacotes com
  padding externo, volumes opacos e transporte de chave via ML-KEM.
- **Política e custo:** gerar autoridade, assinar ou avançar política de época,
  provisionar pepper, cadastrar contador TPM e gerenciar os registros de
  custo. Operações que alteram estado persistente pedem confirmação.
- **Diagnóstico:** versão, plataforma, CET, hora assinada, memória protegida e
  atestação SEV-SNP. Um diagnóstico verde não certifica exclusão física de DMA.

### Provisionar o pepper

Em **Ferramentas → Política e custo**, selecione uma das duas telas:

- **Provisionar pepper digitado:** selecione a chave **pública** da autoridade
  e a política assinada. O programa abre um diálogo Pinentry gráfico separado.
  Digite o pepper aleatório já guardado em **64 dígitos hexadecimais** (32 bytes),
  sem prefixo, espaços ou quebras de linha. Não derive esse valor de uma senha.
  Se usar colar, lembre que o gerenciador de área de transferência pode guardar
  uma cópia. Instale a variante gráfica do Pinentry (por exemplo
  `pinentry-gtk2` ou `pinentry-qt` no Debian). Não há fallback para uma caixa
  de texto na GUI.
- **Provisionar pepper do TPM:** selecione o pacote de pepper já selado, o
  perfil PCR esperado e o identificador do pai persistente, além da chave
  pública e política. Use o auxiliar e os pré-requisitos descritos em
  `README-TPM-PCR-30.md` (incluindo TPM2 e a dependência Python de criptografia).

A resposta do diálogo ou os bytes liberados pelo auxiliar vão por um pipe
privado ao executável nativo. Tk não lê o segredo nem o inclui em argumentos,
variáveis de ambiente, arquivos ou log. O CLI mantém as proteções do host e
só provisiona no keyring após validar a entrada. Guarde o mesmo pepper no
cofre para reprovisionar após reiniciar; a GUI não faz backup dele. O
comando antigo com `--pepper-fd` continua disponível para cofres externos.

O gancho de suspensão `--prepare-sleep` continua no fluxo de integração
com o host. Os auxiliares independentes de acesso e execução atestada
seguem com seus próprios guias (`README-ACESSO.md` e `README-SNP-CANAL.md`).

A interface não reimplementa a cifra. Invoca o binário sem shell, não salva
histórico e deixa as verificações de integridade, CET, política, memória e
destino com a CLI. A reserva da operação inteira é 2 GiB; não é o tamanho da
matriz Argon2id. Esta distribuição sem R3 não habilita reserva DMA física.

## Testes da interface

    make -f Makefile.cifra gui-test
    make -f Makefile.cifra gui-ui-test

O primeiro testa a montagem dos comandos com arquivos sintéticos. O segundo
requer `xvfb-run`, `xauth` e Tkinter: abre a janela, navega nas telas e confere
a versão do binário. Nenhum dos dois substitui um teste de produção em host
qualificado com RAMFS, keyring, CET e os serviços exigidos.
