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
administrador, e emite política Ed25519 com pin da VCEK, medição
e hash do binário final. Obtenha e confira a impressão do ARK e
o TCB por um canal confiável, antes de autorizar uma máquina.
Não baixe certificados ou aprovações de um host não confiável.
Proteja a chave de assinatura e os três arquivos públicos num
sistema medido ou controlado por integridade. O utilitário
escreve em um diretório de saída novo e não possui chave padrão.

O administrador instala os três arquivos sob
/etc/randomx-cifra, pertencentes a root, sem escrita por grupo
ou terceiros. A cifra não coloca a chave da política no
repositório, não busca verificador remoto e não substitui
nessa admissão o seed assinado, TPM, DMA e as demais proteções
já exigidas. --attestation-check testa a política e o laudo
sem carregar chave de cifragem. A política deve nomear a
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
