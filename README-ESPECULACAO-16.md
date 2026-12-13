# Proposta #16: especulação no Argon2id

- O CLI verifica a política BHI do kernel e as proteções por thread antes
  de abrir credenciais. O Argon2id verifica o controle de store bypass
  (SSBD) e de desvios indiretos com leitura de retorno. O coordenador e
  cada worker fazem a admissão; os workers a fazem antes do seccomp.
- GCC usa retpoline inline e Clang usa sua opção equivalente. Os quatro
  arquivos críticos também desabilitam tabelas de salto; preservam o
  modo CET de desvios de entrada, sem pedir a opção GCC incompatível de
  proteção de retorno no mesmo objeto. Os demais arquivos mantêm o
  perfil de compilação anterior.
- Máscaras CMP/SBB prendem os índices de bloco aos limites antes dos
  acessos. Um índice que quebre invariantes cancela a fatia e deixa a
  limpeza sob responsabilidade do caminho cooperativo. Os resultados
  do Argon2id e os formatos dos arquivos não mudam.

O kernel é responsável por IBPB no escalonamento. O programa não
escreve MSR, não abre /dev/cpu/*/msr e não promete disparar uma IBPB
por chamada. A verificação BHI é a proteção que o kernel reporta,
não uma prova independente de proteção do hardware. O CLI recusa
status ausente, desconhecido ou explicitamente vulnerável; não existe
fallback de produção. Uma VM que mascara o sysfs pode ser recusada.
O formato Argon2id continua sendo híbrido, com acessos dependentes
de dados na segunda parte da primeira passagem e nas seguintes.

Referências: [controle especulativo Linux](https://www.kernel.org/doc/html/latest/userspace-api/spec_ctrl.html)
e [mitigações Spectre/BHI](https://kernel.org/doc/html/v6.10/admin-guide/hw-vuln/spectre.html).
