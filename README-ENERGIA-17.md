# Proposta #17: operação protegida contra suspensão

O CLI pede ao logind uma trava em modo block de suspensão,
hibernação e desligamento antes de abrir entradas secretas. O
executável do sistema segura essa trava durante a operação; só recebe
um byte de controle e não recebe senha, chave ou argumentos do usuário.
Se o handshake falhar, o CLI recusa a operação. Ajuda e versão não
precisam de logind. Esse guard não modifica serviços, drivers ou as
preferências globais do host.

Para suspender normalmente, encerre a operação ou cancele com SIGTERM.
SIGPWR também solicita cancelamento; o handler só altera um indicador
atômico. Deixar a limpeza para o fluxo normal evita zerar memória que
ainda está sendo usada por outro thread. O coordenador junta os workers
e libera o pool antes de a trava normal ser solta. Se o guard perder o
auxiliar ou detectar uma diferença de relógios maior que 50 ms
compatível com uma suspensão que contornou o logind, solicita
cancelamento. Uma operação interrompida não retoma do ponto anterior:
é necessário executar novamente e fornecer as credenciais.

O guard não consegue impedir um administrador que ignore inibidores,
um reset forçado ou uma perda de energia. Nesses casos não garante
limpeza antes da suspensão. Não foi instrumentado um registrador
volátil específico de placa-mãe, e o formato de sal em arquivos
cifrados não muda. Chaves ou plaintext que o usuário tenha
explicitamente salvo em ramfs são saídas, não buffers internos
do pool. Bibliotecas que embutam a cifra sem o CLI devem coordenar
a política de energia no seu processo.

Os testes de ciclo do guard usam substitutos para logind e para a
mudança de relógio; não suspendem a máquina. Falta verificar o fluxo
com logind, MEMLOCK e equipamento qualificados.

Referência: [inibidores de energia no systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd-inhibit.html).
