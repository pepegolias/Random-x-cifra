# Proposta #38.R3: candidato de integração da reserva física (Linux 6.12)

Não é uma versão utilizável em produção. Esta árvore **ainda não foi validada
em hardware**. O Intel VT-d pode [adotar PMR do firmware](VT-D-PMR.md)
depois de [qualificar o próprio host](ENROLL-VT-D-HOST.md) na implantação. O kernel genérico retorna `EOPNOTSUPP`; a aplicação não aceita `memfd_secret`, páginas
anônimas ou hugepages como substituto para as matrizes abrangidas pelo R3.

## Montagem e integração

1. Em uma árvore limpa do Linux 6.12, aplique na ordem
   `iommu-rx-pool.patch` e `dma-lease.patch`.
2. Habilite `CONFIG_IOMMU_RX_POOL` e `CONFIG_IOMMU_RX_DMA_LEASE` em x86-64
   com páginas de 4 KiB. A reserva de boot `rxcifra` deve ocupar apenas RAM
   reservada e linearmente mapeada. A opção não autoriza a operação.
3. A matriz principal exige 1 GiB contíguo na reserva; cada cache exige
   mais 256 MiB. A falta de espaço contíguo causa recusa, não fallback.
4. Preserve o controle do nó `/dev/rxcifra-dma`; seu padrão é 0600.
   A aplicação não deve receber privilégios adicionais para contornar
   falha de admissão.

O ioctl pede o tamanho exato e a versão 1. A ABI não aceita indicadores de
prova vindos do chamador. Cada descritor pertence ao `mm` que o abriu e
admite um único `mmap` compartilhado, sem execução nem herança. A VMA
mantém referência ao arquivo; um fechamento antecipado não libera RAM
mapeada. A limpeza no último `fput` independe dos destrutores da aplicação.
O bitmap só volta a admitir o intervalo após a limpeza e a liberação da
proteção; falha na liberação mantém o intervalo em quarentena. Um
notificador recusa suspensão/hibernação enquanto há uma proteção fixada
e não permite novos empréstimos entre preparação e retorno de energia.
Isso não controla os resets ou as transições privadas dos backends. O aplicativo
revalida os atributos de VMA e a recusa de GUP, independentemente do ioctl.

## Pendências distintas

- **Implantação:** revisar a cobertura para a máquina real e gerar o perfil
  incorporado. A exclusão precisa cobrir traduções anteriores, caches,
  rotas diretas e mudanças de topologia/energia.
  Não substituir isso por um argumento de boot, flag de administrador ou
  heurística em sysfs. O caminho de aprovação não é exercitável no kernel
  genérico que deliberadamente recusa todos os pedidos.
- **Validação em hardware (registrada, não executada):** validar uma
  plataforma com o backend acima, conferir a cobertura de PCIe/Thunderbolt,
  acompanhar revogação durante mudanças de topologia e energia, confirmar
  limpeza após término normal e forçado e verificar o funcionamento integral
  com TPM e custos Argon2id de produção. Não usar segredos reais em testes.

A compilação de objetos, as sondas de propriedade de VMA e os testes com
substituições de ioctl não demonstram isolamento físico.
