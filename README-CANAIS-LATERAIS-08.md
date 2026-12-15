# Proposta #08: diversificação temporal e perfil de CPU

Não há mudança no formato nem na saída da KDF. Cada fatia sorteia a
ordem de lançamento das faixas, mas mantém a ordem dos blocos e
aguarda todos os workers antes da próxima fatia. O caminho AVX2
inclui trabalho pseudoaleatório dependente só de uma semente pública,
entre as rodadas de linhas e colunas. Não há chamada extra ao gerador
do kernel a cada bloco: o coordenador gera a semente por worker.

O XOR antes e depois da rodada não preserva a função BlaMka, então
não foi usado como mascaramento. O jitter e as faixas aleatórias não
garantem proteção física. Não houve ensaio de DPA/EMA.

Para a implantação, o administrador define os estados rasos no
perfil do host e configura o firmware/OS. O verificador de leitura
confere controles Intel `no_turbo` ou `cpufreq/boost` e a latência
e ativação dos estados `cpuidle` das CPUs escolhidas:

```sh
python3 kernel/linux-6.12/check-argon2-power.py --cpus <IDs> --max-idle-latency-us <limite-do-host>
```

Substitua os marcadores pelos dados da máquina. A ferramenta recusa
um perfil incompleto; a leitura é uma fotografia dos controles, não
uma medição da frequência nem das emissões. É opcional e não altera
parâmetros de outro processo, do kernel ou do firmware.

Referência das dependências do Argon2id: [RFC 9106 §3.4](https://www.rfc-editor.org/rfc/rfc9106.html#section-3.4).

## Aplicar e restaurar o perfil no host dedicado

O verificador acima continua somente leitura. A ferramenta separada
abaixo **altera** controles do kernel no host dedicado. Boost/turbo é
global e afeta outros processos; os estados ociosos são alterados
somente nas CPUs listadas. As mudanças podem reduzir desempenho e
aumentar consumo em repouso. Não use num host compartilhado nem junto
com outro gerenciador de energia que altere os mesmos controles.

Defina `RX_CPUS` e `RX_MAX_IDLE_US` com os dados do perfil aprovado
e execute como administrador. Use um diretório de snapshot privado,
com arquivo novo:

```sh
python3 kernel/linux-6.12/apply-argon2-power.py apply \
  --cpus $RX_CPUS --max-idle-latency-us "$RX_MAX_IDLE_US" \
  --snapshot /root/rxc-power-before.json
```

O snapshot é gravado antes de qualquer mudança. A ferramenta confere
as escritas, verifica o perfil final e tenta restaurar o que alterou
se uma etapa falhar. Em encerramento forçado não há rollback imediato;
preserve o snapshot para recuperar manualmente no mesmo boot:

```sh
python3 kernel/linux-6.12/apply-argon2-power.py restore \
  --snapshot /root/rxc-power-before.json
```

Não há alteração automática de boot. Confirme novamente o estado após
reboot, hotplug ou reconfiguração do serviço.

## Modelo de mascaramento

`tools/argon2-masked-reference.py` implementa o G de BlaMka com três
compartilhamentos e produtos booleanos aleatorizados em um modelo
funcional. A saída reconstruída é comparada com um cálculo independente
em vetores públicos. Esse código Python não deve processar segredos:
o teste de resultados não certifica ausência de vazamento, nem
substitui uma implementação nativa que controle compilador,
registradores, memória temporária e consumo de aleatoriedade. O motor nativo usa o perfil mascarado por padrão.

`make -f Makefile.cifra argon2id-power-apply-test` executa os testes
locais sem tocar no sysfs real.

## Padrão: perfil nativo mascarado

```sh
make -f Makefile.cifra all argon2id-masked-native-test
build-cifra/randomx-cifra --version
```

O binário deve identificar **mascaramento nativo experimental**.
O CMake também ativa a opção por padrão. Para comparar com a
versão sem máscara nos testes, desligue explicitamente com
`MASKED_ARGON2=0` (Make) ou `-DRANDOMX_MASKED_ARGON2=OFF` (CMake).
O perfil usa três compartilhamentos booleanos, palavras novas do
CSPRNG local nas portas não lineares e soma/multiplicação mascaradas.
As rodadas sobre linhas e colunas, e o XOR final com o bloco de
realimentação, ocorrem antes de recompor os valores. As matrizes
de entrada/saída da compressão continuam no formato original. A
mesma entrada continua produzindo a mesma saída com máscaras
diferentes; a #07 continua comparando as duas derivações.

Esse perfil está ligado por padrão ao caminho de preenchimento real.
Continuam pendentes o ensaio de vazamento, a avaliação do binário
otimizado e a medição no host-alvo. Ainda existem
dados sem máscara nas fronteiras de bloco e em outras etapas da
cifra. Compartilhar valores em C não garante isolamento físico de
registradores, acessos à memória ou transições de SIMD. Não usar a
opção como declaração de resistência DPA/EMA ou de ordem certificada.

É um candidato de custo elevado: cerca de 1,5 MiB de palavras
aleatórias só para as portas da permutação de cada bloco de 1 KiB,
além das máscaras de entrada e do apagamento. O teste usa blocos
públicos reduzidos; o custo de uma derivação completa ainda não foi
medido. O modelo e a compilação mascarada não alteram o formato
RXCIFR15 nem o número de passes.
