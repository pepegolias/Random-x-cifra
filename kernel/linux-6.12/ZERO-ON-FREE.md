# Zerar memória quando o kernel Linux 6.12 a libera

Para um kernel já instalado, habilite `init_on_free=1` nos parâmetros
da entrada de inicialização do host. Remova argumentos conflitantes,
mantenha uma entrada de recuperação e reinicie quando for seguro.
Não precisa recompilar um kernel Linux 6.12 para ativar essa opção.

Para uma imagem nova, incorpore `zero-on-free.config` à configuração
normal do projeto, sem substituir os demais fragmentos. Exemplo a partir
das fontes Linux 6.12, com o caminho do repositório definido em `RXC_SRC`:

```sh
scripts/kconfig/merge_config.sh -m .config "$RXC_SRC/kernel/linux-6.12/zero-on-free.config"
make olddefconfig
scripts/config --state INIT_ON_FREE_DEFAULT_ON
```

O último comando deve retornar `y`. O parâmetro de boot
`init_on_free=0` pode sobrescrever o valor da compilação. Para verificar
o estado **efetivo**, rode no host (não no contêiner) após iniciar:

```sh
python3 kernel/linux-6.12/check-zero-on-free.py
```

A checagem é somente leitura. Código 0 confirma `heap free:on` no log
do boot atual; 1 registra `off`; 2 significa que não foi possível
confirmar. Ela não trata a mera presença de `init_on_free=1` na linha
de comando como prova. Se a leitura do log for restrita, rode como
administrador autorizado no host.

Com `SIGKILL`, a aplicação não executa destrutores. A configuração
ativa a zeragem no alocador do kernel quando memória elegível é
devolvida; não zera páginas que ainda tenham referências e não
significa sobrescrever toda a RAM imediatamente. O pool reservado
DMA mantém a sua própria zeragem quando a última referência é
liberada. A opção não cobre dados já copiados para disco, snapshots,
dumps do hipervisor ou perda de energia. Também pode ter custo de
desempenho; meça no host de produção antes de promover a configuração.

Fontes Linux 6.12:
- [Kconfig: INIT_ON_FREE_DEFAULT_ON](https://github.com/torvalds/linux/blob/v6.12/security/Kconfig.hardening#L216)
- [Inicialização e diagnóstico efetivo](https://github.com/torvalds/linux/blob/v6.12/mm/mm_init.c#L2296-L2402)
