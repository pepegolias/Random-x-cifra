# Evidências do candidato #38.R3

Base do repositório: `321f22df2ac2c2ba4d294cb0731316a9f90858f251db19f42c0b4823211d7be1`.
Este patch cumulativo inclui a correção anterior de devolução da matriz.
A árvore privada do GitHub não foi alterada.

## Executado

- `make -f Makefile.cifra all` em Linux x86-64.
- `dma-reservation-test`: oito cenários com ioctl/VMA simulados. Validam
  dispositivo ausente ou inadequado, recusa e interrupção do ioctl,
  propriedades incompletas, VMA inadequada, extensão desalinhada e
  limpeza antes da liberação do mapeamento simulado.
- `pool-loan-test`, `platform-dma-test`, `dma-watch-test`,
  `dma-slice-guard-test`, `dma-cache-api-guard-test`, `dma-cache-guard-test`,
  `dma-cache-jit-guard-test`, `dma-cipher-guard-test`,
  `dma-vm-api-guard-test`, `iv-journal-dma-test`, `journal-dma-test` e
  `vm-cache-key-lifecycle-test` concluíram sem erros.
- Grupo `all` de `security-v11-tests`: 113 verificações, com fixtures.
- Linux 6.12 oficial, SHA-256
  `b1a2562be56e42afb3f8489d4c2a7ac472ac23098f1ef1c1e40da601f54625eb`:
  compilação x86-64 dos objetos `rx-dma-lease.o`, `iommu.o` e `memblock.o`
  após aplicar os dois patches. Não houve boot deste kernel modificado.

## Qualificação por host

- Compilaram `rx-vtd-pmr.o`, `iommu.o`, `dmar.o`, `rx-dma-lease.o`
  e `sha256.o` em Linux 6.12 x86-64 com um perfil sintético de compilação.
- Passaram 10 testes sintéticos do utilitário de qualificação, incluindo
  mudança de BIOS/DMAR, UUID placeholder, VM e evidência incompleta.
  O perfil sintético de compilação nunca foi instalado ou habilitado.
- **Implantação e hardware:** nenhum host físico foi matriculado e o
  kernel modificado não foi inicializado. Revisar a cobertura do host
  de destino e executar os testes físicos descritos em
  [ENROLL-VT-D-HOST.md](ENROLL-VT-D-HOST.md) antes de usar.
