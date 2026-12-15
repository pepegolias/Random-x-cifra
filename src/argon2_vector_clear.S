.text
.p2align 4
.globl rx_argon_vector_clear
.hidden rx_argon_vector_clear
.type rx_argon_vector_clear,@function
rx_argon_vector_clear:
    endbr64
    vzeroall
    test %edi,%edi
    jz .Lvector_done
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    vpxord %zmm\n,%zmm\n,%zmm\n
    .endr
    .irp n,0,1,2,3,4,5,6,7
    kxorw %k\n,%k\n,%k\n
    .endr
.Lvector_done:
    ret
.size rx_argon_vector_clear,.-rx_argon_vector_clear

.p2align 4
.globl rx_argon_vector_check_xmm
.hidden rx_argon_vector_check_xmm
.type rx_argon_vector_check_xmm,@function
rx_argon_vector_check_xmm:
    endbr64
    fxsave64 (%rdi)
    lea 160(%rdi),%rsi
    xor %edx,%edx
    mov $32,%ecx
.Lxmm_check:
    orq (%rsi),%rdx
    add $8,%rsi
    sub $1,%ecx
    jne .Lxmm_check
    xor %eax,%eax
    mov $64,%ecx
    cld
    rep stosq
    test %rdx,%rdx
    setne %al
    ret
.size rx_argon_vector_check_xmm,.-rx_argon_vector_check_xmm
.section .note.GNU-stack,"",@progbits
