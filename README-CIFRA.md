# RandomX-Cifra — revisão isolada #34 / #38, 22/10/2026

Leia primeiro REVIEW-34-38.md e reports/review-34-38/resultado.md.
Este pacote contém alterações compiladas sobre o pacote recuperado 15.1.0.
Não substitui nem confirma a candidata cumulativa 15.2.0 relatada anteriormente;
a reconciliação com seus bytes e checkpoint permanece pendente.

O texto abaixo documenta o pacote-base e seus resultados históricos, não os
testes desta revisão. As equações adicionais estão em equacoes-cifra-review-34-38.md.

## Implantação da proposta #38

Veja [Implantação e aceitação da proteção DMA](DEPLOYMENT-DMA.md).
As checagens de plataforma e de eventos não atestam exclusão física
da memória Argon2id. A versão atual não atende integralmente à proposta #38.

## Documentação original do pacote-base 15.1.0, proposta #04

Leia VALIDACAO.md, TPM-COUNTER.md e equacoes-cifra-v0.17.md.
Backend Linux TPM2 NV integrado a geracao do salt. Novos salts/cifragens exigem
indice previamente provisionado e RXC_TPM_NV_INDEX/RXC_TPM_NV_NAME configurados.
O pacote nao provisiona ou reseta hardware automaticamente. Perfis com auth
nao vazia nao sao suportados nesta candidata. O ambiente de destino precisa
fornecer o TPM compativel e manter o controle administrativo da hierarquia.

256 verificacoes direcionadas passaram, com fixtures TPM identificadas.
Validacao fisica TPM, roundtrip integral e entre hosts permanecem pendentes.
O formato dessa revisão histórica era RXCIFR17 (leitura RXCIFR15/16 preservada), memória 1 GiB principal/256 MiB cache, quatro passes e demais
protecoes preservados. Pacotes anteriores preservados; sem migracao automatica.

Compile em source: make -f Makefile.cifra. Testes TPM de protocolo:
make -f Makefile.cifra hardware-counter-test. Fontes completas, executavel,
bibliotecas, equacoes, instalador e relatorios incluidos.

## Proposta #39 (primeira etapa)

Veja [entropia e geração da VM](README-ENTROPIA-39.md) para o escopo,
a validação e as restrições do candidato.

## Proposta #40 (primeira etapa)
Veja [saídas sensíveis em ramfs](README-ARMAZENAMENTO-40.md).

- [Proposta #41: filtro seccomp dos workers Argon2id](README-ISOLAMENTO-41.md)

- Proposta #07: checagem redundante no Argon2id, sem mudança de formato. Ver a adenda nas [equações v0.17](equacoes-cifra-v0.17.md) e o alvo `argon2id-integrity-test`.

- [Proposta #08: diversificação temporal e perfil de energia](README-CANAIS-LATERAIS-08.md).

- [Proposta #09: isolamento de núcleos e política de especulação](README-ISOLAMENTO-CPU-09.md).

- [Proposta #10: ratchet de sessão em memória](README-RATCHET-10.md).

- [Proposta #11: volume opaco](README-VOLUME-OPACO-11.md).

- [Proposta #12: evolução de verificadores](README-CUSTO-12.md).

- [Proposta #13: salt e testemunho de snapshot](README-SNAPSHOT-13.md).

Veja [RXCIFR16 e transporte ML-KEM](README-PQ-14.md).

Veja [integridade do executável Linux](README-INTEGRIDADE-15.md).

Veja [mitigações de especulação no Argon2id](README-ESPECULACAO-16.md).
Veja [proteção contra suspensão no CLI](README-ENERGIA-17.md).

Veja [perfil de grafo RXCIFR17](README-GRAFO-18.md).
Veja [qualificação TME/SME e tráfego de cobertura](README-BARRAMENTO-19.md).

Veja [saúde do salt](README-ENTROPIA-20.md).
Veja [proteção contra deduplicação KSM](README-KSM-21.md).

Veja [integridade da matriz em DRAM](README-DRAM-22.md).
Veja [limpeza de registradores SIMD](README-SIMD-23.md).

Veja [arena protegida e metadados imutáveis](README-ARENA-24.md).
Veja [triagem da plataforma antes das credenciais](README-PLATAFORMA-25.md).

Veja [Shadow Stack e pilha de sinais](README-CET-26.md).
Veja [política sem swap e cifragem nas pausas](README-SWAP-27.md).
Veja [pacotes de tamanho aproximado](README-PADDING-28.md).

Para migrar o diário TPM e configurar tempo assinado para HTTPS, veja
[Proposta #31: barreira temporal](README-TEMPO-31.md).

## Canal de execução isolada da base reconciliada

Veja [README-SNP-CANAL.md](README-SNP-CANAL.md) para a candidata de
execução do núcleo inteiro via AMD SEV-SNP sobre esta linha.

## Linha principal atualizada, sem R3

Esta linha parte das revisões reconciliadas e integra WAV v2, padding
autenticado, Shamir, as partes experimentais das propostas #29/#30 e o
canal facultativo AMD SEV-SNP. Ela **não solicita a reserva R3**. O
código com R3 fica no [repositório separado](https://github.com/pedrotavaresbj42-gif/Chatgpt-burro-fdp).
Veja [DEPLOYMENT-DMA.md](DEPLOYMENT-DMA.md).

Novos arquivos do CLI usam [RXCIFR19](equacoes-cifra-v0.19.md), com expansão SubBytes na função de rodada, derivação larga própria e nonces públicos autenticados. O CLI obtém os
dois nonces de 32 bytes numa chamada HTTPS à API csprng.xyz ao cifrar,
mesmo com `--salt`. Se a API falhar, não grava o arquivo nem o target.
Para abrir, lê os nonces do arquivo, sem consultar essa API. A sobrescrita
da RAM continua usando o gerador local. O leitor suporta RXCIFR15/16/17/18/19
sob as regras de cada formato; não espere que o executável antigo
abra arquivos novos. As demais exigências da revisão, incluindo
Shadow Stack CET, topologia de CPU, RAMFS para saídas sensíveis e
provisionamento TPM quando exigido, **não** foram desativadas. O
ambiente real de produção ainda precisa ser validado.

## Testes de formato e de ponta a ponta

`make -f Makefile.cifra offline-test` confere componentes offline, incluindo
a serialização e os vetores do formato. Não roda um seal real. Para testar
o CLI de produção, use um host já provisionado (incluindo pepper, política
assinada, TPM, serviço de tempo e controles do perfil da variante), rede
para o padding e os nonces públicos e um diretório RAMFS privado:

```sh
make -f Makefile.cifra qualified-test RXC_TEST_RAMFS=/caminho/ramfs-privado
```

O teste real cria arquivos temporários no RAMFS, confere o cabeçalho
RXCIFR19 de 2.624 bytes, os quatro passes, o padding e a recuperação
byte por byte. Falha de pré-requisito não conta como teste aprovado.
