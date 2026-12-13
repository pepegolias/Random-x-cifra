# RandomX-Cifra — revisão isolada #34 / #38, 22/10/2026

Leia primeiro REVIEW-34-38.md e reports/review-34-38/resultado.md.
Este pacote contém alterações compiladas sobre o pacote recuperado 15.1.0.
Não substitui nem confirma a candidata cumulativa 15.2.0 relatada anteriormente;
a reconciliação com seus bytes e checkpoint permanece pendente.

O texto abaixo documenta o pacote-base e seus resultados históricos, não os
testes desta revisão. As equações adicionais estão em equacoes-cifra-review-34-38.md.

## Documentação original do pacote-base 15.1.0, proposta #04

Leia VALIDACAO.md, TPM-COUNTER.md e equacoes-cifra-v0.17.md.
Backend Linux TPM2 NV integrado a geracao do salt. Novos salts/cifragens exigem
indice previamente provisionado e RXC_TPM_NV_INDEX/RXC_TPM_NV_NAME configurados.
O pacote nao provisiona ou reseta hardware automaticamente. Perfis com auth
nao vazia nao sao suportados nesta candidata. O ambiente de destino precisa
fornecer o TPM compativel e manter o controle administrativo da hierarquia.

256 verificacoes direcionadas passaram, com fixtures TPM identificadas.
Validacao fisica TPM, roundtrip integral e entre hosts permanecem pendentes.
Formato RXCIFR15, memoria 1 GiB principal/256 MiB cache, quatro passes e demais
protecoes preservados. Pacotes anteriores preservados; sem migracao automatica.

Compile em source: make -f Makefile.cifra. Testes TPM de protocolo:
make -f Makefile.cifra hardware-counter-test. Fontes completas, executavel,
bibliotecas, equacoes, instalador e relatorios incluidos.

## Compilação, pacote e testes locais

- Compile com make -f Makefile.cifra -j2 all (saída padrão: build-cifra).
  O empacotamento local é sh package-local.sh [build-dir] [release-dir].
  Não exige logs externos e não modifica o destino se faltar um artefato.
- O pacote inclui SDK e equações v0.17. Dentro dele, sh install.sh
  --prefix /diretorio/absoluto verifica os hashes e não sobrescreve
  arquivos diferentes.
- make -f Makefile.cifra release-smoke-test verifica identidade,
  comportamento fail-closed e as checagens disponíveis no host. O
  alvo make -f Makefile.cifra test inclui WAV no grupo all; wav-test
  também pode ser rodado isoladamente.
- CMake com BUILD_TESTING registra testes no CTest. Os testes que
  intercalam fixtures via linker só estão disponíveis no build estático.
- offline-test é o roundtrip de produção para RXCIFR15. Use exclusivamente
  uma máquina de teste qualificada, com TPM, pepper e política já
  provisionados; selar reserva uma posição no contador TPM. O alvo
  não altera proteções nem finge aprovação se o host recusar.

### Padding dos arquivos criados por `seal`

O executável pede exatamente 1.024 bytes a `https://csprng.xyz/v1/api`
pela interface HTTPS que a cifra já usa. Envia só o tamanho fixo do pedido;
não envia a mensagem, o comprimento original, a chave, o IV ou o salt.
A resposta passa pela validação HTTPS/JSON/Base64 existente. Falha na
consulta interrompe antes de reservar o IV ou publicar saídas.

Antes de cifrar, monta **mensagem | padding aleatório | comprimento
original LE64**. O resultado ocupa um múltiplo de 1.024 bytes e sempre
inclui pelo menos um byte aleatório. O bit 63 do campo de comprimento
do cabeçalho marca a extensão; os bits restantes dão apenas o tamanho
preenchido. Esse cabeçalho e o conteúdo são autenticados. Após a
autenticação, o novo `unlock` valida e descarta o padding; não consulta
a API. Arquivos RXCIFR15 antigos continuam legíveis. O executável antigo
não abre os novos arquivos com o bit de padding. O limite do texto
original permanece 64 MiB. O WAV, quando usado, carrega o contêiner
completo e pode precisar de mais capacidade.

Isso não altera o bloco, a função Feistel nem a derivação. O provedor
pode conhecer os bytes de padding e os metadados de rede do pedido;
a segurança não depende de esses bytes ficarem secretos.
