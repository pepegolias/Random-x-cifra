# Proposta #25: triagem da plataforma

Antes de abrir credenciais, o CLI exige passar pela triagem de
plataforma. CPUID e a evidência de VMGenID anunciam convidados;
convidados anunciados exigem a política e o laudo SEV-SNP;
evidências inconclusivas são recusadas.
A triagem compara amostras de latência de uma instrução pública
com leituras ordenadas do TSC, descarta amostras inconsistentes
ou que cruzam uma migração de CPU e recusa desvios persistentes no caminho físico.
Um único pico não é tratado como prova de interferência.

Execute randomx-cifra --platform-check para ver o resultado sem
carregar dados secretos. Mesmo uma plataforma admitida não está
atestada: o teste é heurístico, um hipervisor pode falsear CPU e
relógios, e um host nativo pode ser recusado sob certas condições.
O CLI conserva a checagem de rastreamento e o processo não
dumpável da #15, e consulta o estado de depuração fornecido
pelo kernel antes de carregar segredos.

Veja [admissão SEV-SNP e módulo de depuração](README-SNP-25.md).
TDX e SGX não são aceitos sem um verificador dedicado.

Referência de atestação de convidado:
[Linux AMD Memory Encryption](https://docs.kernel.org/arch/x86/amd-memory-encryption.html).
