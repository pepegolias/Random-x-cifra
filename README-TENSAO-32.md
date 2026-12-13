# #32: diagnóstico de integridade aritmética e requisitos do host

O RandomX-Cifra executa vetores públicos de resposta conhecida (soma e
multiplicação inteiras com carry e um produto matricial 3 × 3 em int64 e
binary64). A sonda roda antes da derivação e do hash inicial do cache;
o coordenador e cada worker também a repetem depois da afinidade e
antes do preenchimento da matriz. Cada resultado das duas rotas é
comparado com uma constante independente. As contas em ponto flutuante
usam apenas inteiros exatamente representáveis. O teste não recebe
credenciais, não muda chaves, contêineres nem parâmetros da KDF e não
executa syscalls no caminho normal da sonda.

Falha no worker passa pelo cancelamento existente: para o preenchimento,
aguarda os workers e só então limpa matriz e temporários. Como na #07,
uma falha física correlacionada ou seletiva pode escapar. A checagem de
integridade redundante da #07 continua separada e ativa.

## Perfil de implantação para host físico dedicado

O verificador opcional de implantação, de **somente leitura**, confere
requisitos observáveis do Linux: driver e dispositivos MSR indisponíveis,
carregamento de módulos desativado, governador `performance` e frequência
mínima e máxima solicitadas iguais em cada CPU indicada. Inclua os
workers e o coordenador na lista. Execute no host físico provisionado,
não no namespace de um contêiner ou na VM.

```sh
python3 kernel/linux-6.12/check-argon2-voltage.py --cpus 0 2 4 6
make -f Makefile.cifra argon2-alu-check-test
```

O verificador não muda a configuração, não roda automaticamente no
instalador e não serve de atestação. Leia a política de frequência como
uma fotografia, não como prova de frequência/tensão fixa durante a KDF.
Não se usa um bit MSR genérico para declarar proteção de um modelo
desconhecido. Para máquinas Intel afetadas, o bloqueio de subtensão tem
de ser confirmado no firmware qualificado para o modelo. Numa VM, os
controles do guest não comprovam o bloqueio no host. Não há validação
física nem verificação autenticada de firmware nesta alteração.

Referências: [orientação da Intel](https://www.intel.com/content/www/us/en/support/articles/000055804/processors.html)
e [Linux CPUFreq](https://www.kernel.org/doc/html/latest/admin-guide/pm/cpufreq.html).
