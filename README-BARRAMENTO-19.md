# Proposta #19: criptografia de RAM e tráfego de cobertura

O CLI recusa operações protegidas antes de ler credenciais se não
conseguir confirmar criptografia de memória ativa. Não modifica
firmware, kernel ou registradores de configuração. Ajuda e versão
funcionam sem a qualificação. Para aplicações que embutam a biblioteca
sem o CLI, a política de qualificação cabe à aplicação hospedeira.

- AMD físico: exige a capacidade SME, a flag SME que o kernel Linux
  apresenta como ativa em todos os registros de CPU e ausência de
  um hipervisor anunciado. Não equivale a prova de SEV/SNP para VMs.
- Intel físico: o administrador pode executar separadamente
  tools/qualify_intel_tme.py em um host Linux qualificado com o
  driver MSR habilitado. O utilitário só lê MSRs, exige TME ativo e
  travado em todos os CPUs online, sem bypass e sem faixa de exclusão,
  e grava uma evidência pública e temporária em /run. O CLI lê a
  evidência root-owned vinculada ao boot e à lista atual de CPUs,
  sem abrir MSRs e sem precisar ser executado como root.
  O arquivo é perdido no reboot e deve ser refeito pelo administrador.
  O host, o kernel, o firmware e o administrador continuam na base de
  confiança; não é atestação contra um hipervisor ou root hostil.
- Para convidados, há admissão somente com atestação compatível e os
  demais gates ativos. A atestação não substitui o provedor DMA
  qualificado. CPUID isolado não prova criptografia.

O laço dependente de dados faz leituras de cobertura em duas páginas
auxiliares sem segredos, com sequência de van der Corput, flush e
barreira. Usamos CLWB, se disponível, apenas para linhas do buffer
público. O volume de tráfego adicional é fixo por bloco executado, mas
a latência e o que chega fisicamente ao barramento não são garantidos.
Os valores criptográficos e os formatos anteriores não mudam por
causa dos acessos de cobertura.

A cada fatia dependente de dados, o coordenador prepara duas páginas
novas por faixa e as move com mremap para posições sorteadas de uma
arena virtual reservada, antes de iniciar os workers. Os frames novos
são materializados por escrita enquanto os anteriores ainda estão
ativos. mremap, isoladamente, só muda a posição virtual. Bloqueio,
DONTDUMP, DONTFORK e ausência de THP continuam nas páginas auxiliares;
se uma realocação falhar, elas não são liberadas para a nova fatia.

A matriz secreta do Argon2id standalone não deixa a reserva DMA.
Seus índices lógicos de 4 KiB são distribuídos por uma permutação
aleatória dentro da reserva existente. Isso dispersa vizinhos lógicos
entre os frames da própria reserva sem tentar remapear a VMA imposta
pelo driver nem duplicar dados secretos numa alocação comum. O cache
RandomX continua linear para não quebrar os consumidores nativos;
suas páginas públicas de cobertura também são realocadas por fatia.
A permutação não muda os resultados nem a compatibilidade.

Também não se afirma que criptografar RAM, permutar índices ou
misturar tráfego oculte todos os endereços físicos. A validação da
plataforma e as medições de barramento ficam pendentes.

Referências: [SME no kernel Linux](https://docs.kernel.org/6.14/arch/x86/amd-memory-encryption.html),
[ativação de TME](https://docs.openedgeplatform.intel.com/2025.2/edge-ai-suites/smart-intersection/security_features/enable_tme.html)
e [especificação Intel TME](https://cdrdv2-public.intel.com/679154/multi-key-total-memory-encryption-spec-1.4.pdf).

O lease secreto não é remapeado durante o cálculo. Remapear uma página
isolada dividiria o mapeamento cujo endereço e tamanho são registrados
no pool e usados pelos workers, pela checagem da DRAM e pela limpeza.
Mover a VMA inteira antes de emprestar ponteiros é um caminho a
qualificar separadamente. A reserva de um destino `PROT_NONE` sob
`MCL_FUTURE` também pode estourar o limite de memória bloqueada,
mesmo sem alocar RAM física. Não é feito fallback para páginas fora
da reserva.
