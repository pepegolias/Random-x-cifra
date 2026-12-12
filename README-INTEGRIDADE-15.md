# Proposta #15: integridade do executável Linux

O CLI verifica no início o BLAKE2b-512 da seção .text que está executando.
O linker define os limites e o utilitário pós-link mede e grava a
medição em seção somente de leitura separada. Em caso de divergência,
ausência da medição ou processo já rastreado, encerra antes de ler a
chave, sem sinal forçado. Usa NO_NEW_PRIVS, processo não-dumpável e
TracerPid; não usa PTRACE_TRACEME, que mudaria a relação de rastreamento
com o processo pai. A medição inicial usa somente bytes públicos e não
muda o BLAKE2b usado para segredos. No alvo hermético a passagem final de
limpeza usa instrução inline, mantendo a passagem aleatória e a política
de falha já existentes. Validações de comprimento permanecem em C/C++.

## Perfis de compilação

- Make padrão: verificação de integridade obrigatória, com libcurl carregada
  conforme a política existente. Não é hermético nem serve para testar
  resistência ao injetor do carregador dinâmico.
- Make hermético: use make -f Makefile.cifra hermetic e forneça
  STATIC_CURL_LIBS com toda a cadeia das bibliotecas estáticas de uma
  libcurl com OpenSSL. O binário fica em build-cifra-hermetic. Prefira
  OpenSSL 3.5+ compilado sem DSO e curl mínimo sem módulos externos.
  Não há fallback dinâmico. O build confere static PIE, RELRO com binding
  imediato e ausência de intérprete ELF ou DT_NEEDED. O Argon2id interno
  é embutido sem símbolos exportados. O OpenSSL não lê configuração
  externa durante inicialização. Para hermeticidade completa, use também
  uma libc/cadeia DNS que não carregue plugins de NSS.
- CMake: RANDOMX_CIFRA_HERMETIC=ON com BUILD_SHARED_LIBS=OFF e
  RANDOMX_CIFRA_STATIC_CURL_LIBRARIES definindo a cadeia de bibliotecas
  estáticas. Python 3 e GNU binutils são necessários para o pós-link.
- Defina HERMETIC_SIGN_KEY (Make) ou RANDOMX_CIFRA_SIGNING_KEY (CMake) com
  caminho para uma chave Ed25519 protegida, fora do repositório. A versão
  assinada exige a assinatura do digest embutido e MEMLOCK para verificá-la.
  Use caminho de saída/compilação exclusivo por perfil.

A assinatura e a medição não dão confiança num binário entregue por fonte
hostil: um invasor capaz de trocar o arquivo inteiro também pode trocar
o verificador ou a chave embutida. Valide o artefato integral por um
signatário previamente confiável ou uma política do host, como IMA.
Não há promessa de proteção contra root, kernel, hipervisor hostil,
injeção anterior a main em um build dinâmico ou alteração após a medição.
O teste de adulteração usa cópias descartáveis do binário. O build do CLI
hermético completo ainda depende dos arquivos estáticos ausentes nesta VM.
