# Proposta #24: arena da KDF e metadados imutáveis

A matriz e o cache continuam em reservas obtidas por mmap direto
do dispositivo DMA do kernel, não no heap genérico. A chamada
agora fornece um endereço preferencial sorteado pelo CSPRNG, sem
MAP_FIXED: o kernel não substitui um mapeamento existente.
Preservamos a reserva DMA em vez de colocar a matriz secreta
num mmap anônimo comum.

Cada fatia recebe uma cópia dos metadados acessíveis ao worker
numa arena anônima separada do heap, com guardas PROT_NONE,
bloqueio, DONTDUMP e DONTFORK. A página fica somente leitura
até todos os workers terminarem. Não contém o ponteiro do
contexto que recebe a senha, nem o dispatcher genérico de blocos.
Os descritores de faixa ficam numa tabela de tamanho fixo.

Depois de juntar os workers, a página é reaberta para escrita,
limpa e devolvida por chamada direta. A matriz, os metadados
imutáveis e o controle mutável não foram fundidos num único VMA:
têm proprietários, permissões e ciclos de vida diferentes. Isso
não promete eliminar globalmente toda alocação da libc, C++,
pthread, OpenSSL ou rede. O resultado criptográfico não muda.
