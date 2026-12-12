#pragma once
#ifdef __cplusplus
extern "C" {
#endif
// wide must be nonzero only if CPU and OS expose usable AVX-512F.
void rx_argon_vector_clear(int wide);
// Checks the sixteen legacy XMM slots in a 16-byte aligned 512-byte image;
// erases the complete image on either exit. Does not audit kernel context.
int rx_argon_vector_check_xmm(void* image);
#ifdef __cplusplus
}
#endif
