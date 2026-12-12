# Proposta #25: admissão SEV-SNP e depuração

O caminho de convidado aceita somente SEV-SNP com VMGenID e
relatório v2/v3 assinado pela VCEK autorizada. O firmware recebe
um desafio fresco ligado ao SHA-256 do executável; a cifra
confere o desafio no laudo, a assinatura ECDSA P-384, VMPL 0,
política sem debug e sem agente de migração, medição de boot,
SVN mínimo, validade e TCB aprovado. O TCB atual, comprometido,
de lançamento e reportado devem coincidir com a política
conservadora. A política também pode exigir bits de mitigação
do laudo. TDX, SGX, VLEK e outros perfis não são aceitos.

O signatário de política é provisionado fora da cifra. O
utilitário tools/create_snp_policy.py verifica a cadeia inicial
AMD ARK–ASK–VCEK com a impressão do ARK fornecida pelo
administrador, com validade X.509 conferida nos dois limites do intervalo
Roughtime autenticado. O emissor consulta um CLI confiável e já instalado
(`--time-cli /caminho/absoluto`) e não executa o binário candidato.
Emite política Ed25519 com pin da VCEK, medição
e hash do binário final. Obtenha e confira a impressão do ARK e
o TCB por um canal confiável, antes de autorizar uma máquina.
Não baixe certificados ou aprovações de um host não confiável.
Proteja a chave de assinatura e os três arquivos públicos num
sistema medido ou controlado por integridade. O utilitário
escreve em um diretório de saída novo e não possui chave padrão.

O administrador instala os três arquivos sob
/etc/randomx-cifra, pertencentes a root, sem escrita por grupo
ou terceiros. A cifra não coloca a chave da política no
repositório, não envia chaves de cifragem e não substitui
nessa admissão o seed assinado, TPM, DMA e as demais proteções
já exigidas. --attestation-check testa a política e o laudo
sem carregar chave de cifragem. Tanto a política quanto a VCEK precisam
cobrir todo o intervalo autenticado pelos três servidores Roughtime.
A política deve nomear a
medição de um guest com firmware e kernel confiáveis; a
medição SNP não substitui a integridade do disco e do SO.

## Depuração

kernel/rxc-debug é um módulo Linux x86-64. Deve ser compilado
contra os cabeçalhos do kernel de destino e instalado pelo
administrador de ambiente qualificado, conforme a política de
assinatura de módulos do host. Não há carregamento automático.

O dispositivo /dev/rxc_debug_state responde somente à própria
thread que faz a consulta e não devolve endereços, valores
brutos de registradores ou dados de terceiros. O módulo
verifica rastreamento e o DR7 ativo/salvo, que habilita os
endereços de breakpoint DR0–DR3. DR6 é status, não habilitação,
e DR4–DR5 são reservados. O driver não escreve registradores
nem cria uma sessão ptrace. O CLI exige resultado limpo antes
de abrir credenciais, também na thread da operação.

Essa consulta é uma observação pontual, não uma prova contra
kernel ou hipervisor hostil nem uma garantia sobre todos os
breakpoints futuros. A triagem de temporização continua sendo
heurística. Não reduzimos nenhuma proteção para aceitar um
host de teste.

Referências: [ABI SEV-SNP da AMD](https://docs.amd.com/v/u/en-US/56860_PUB_SEV_SNP)
e [interface SEV-SNP guest do Linux](https://docs.kernel.org/virt/coco/sev-guest.html).


## Autorização remota obrigatória no convidado SNP

O programa `rxc-snp-verifier` roda em uma autoridade independente do
convidado. O guest recebe apenas a chave pública Ed25519 dessa autoridade
(`snp-verifier.pub`, 32 bytes, root-owned). O verificador mantém, em
`/etc/randomx-cifra/verifier`, seus próprios pins de autoridade, política
assinada e VCEK, e `snp-verifier.seed` (32 bytes, modo 0600 ou 0400,
proprietário da conta de serviço). O diretório e os pins são de root e
não permitem escrita por grupo nem terceiros.

Para cada conexão, execute uma instância do verificador em modo
entrada/saída binárias, através de transporte independente e autenticado
(por exemplo, SSH com chave de host fixada e comando forçado, sem PTY e
sem login de root). No guest, o relay root-owned em
`/run/randomx-cifra/snp-verifier.sock` encaminha a conexão
bidirecional de imediato; não pode aguardar EOF para encaminhar.
Restrinja o acesso ao socket. O relay não possui a chave da autoridade
e não pode emitir recibo. Este patch não instala nem inicia o transporte.

Os dois lados geram desafios novos. O verificador confere por conta
própria a política, validade Roughtime, identidade prevista do binário
e assinatura completa do laudo antes de emitir o recibo. A cifra também
confere o laudo e a assinatura do recibo, vinculada a essa sessão,
antes de abrir entradas secretas. Ausência, erro ou atraso do serviço
impede uso em SNP; não afeta a admissão de um host nativo. O binário
esperado é vinculado ao desafio; confiar que o programa declarado é o
que está rodando ainda exige a cadeia de boot e a medição admitidas.

Em um convidado com política SNP provisionada no caminho padrão,
o CLI também recusa fallback para a modalidade nativa em caso de
ausência de identificação da VM. Hosts nativos sem política SNP
continuam usando o gate de criptografia de memória existente.

`deploy/snp/` traz exemplos para o relay SSH com socket ativado por
systemd. Crie a conta exclusiva do relay, o grupo de acesso ao socket
e os pins do transporte antes de habilitar as unidades. Na autoridade,
a chave de transporte do relay deve autorizar apenas o comando
`rxc-snp-verifier`, sem PTY, encaminhamento ou shell interativo.
A autoridade deve receber as três âncoras Roughtime pela configuração
do serviço (não por conteúdo enviado pelo cliente).

O CLI de diagnóstico e o verificador usam a política existente de memória
protegida; configure um limite MEMLOCK adequado na conta da autoridade.
