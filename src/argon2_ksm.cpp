#include "argon2_ksm.hpp"
#include <immintrin.h>
#include <stdexcept>
#include <sys/resource.h>
namespace rxargon { namespace ksm {
void probe_public_page(volatile uint64_t* addr){
    if(!addr)throw std::invalid_argument("Pagina de sondagem ausente");
    // The page is already writable, prefaulted and never contains secrets.
    // Warm accounting and fence RDTSC. A slow write alone is not evidence.
    rusage warm{},before{},after{};
    if(getrusage(RUSAGE_THREAD,&warm)||getrusage(RUSAGE_THREAD,&before))
        throw std::runtime_error("Contadores da sondagem de pagina indisponiveis");
    _mm_lfence();
    const auto start=__rdtsc();
    *addr=*addr^UINT64_C(0x5a9c31df772b405e);
    _mm_mfence();_mm_lfence();
    const auto end=__rdtsc();
    if(getrusage(RUSAGE_THREAD,&after)||end<start||
       after.ru_minflt<before.ru_minflt||after.ru_majflt<before.ru_majflt)
        throw std::runtime_error("Sondagem de pagina inconsistente");
    if(suspect_cow(before.ru_minflt,after.ru_minflt,before.ru_majflt,after.ru_majflt,end-start))
        throw std::runtime_error("Falha de pagina inesperada na sondagem KSM");
}
}}
