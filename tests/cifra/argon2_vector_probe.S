.text
.globl rx_test_vector_probe
.type rx_test_vector_probe,@function
rx_test_vector_probe:
    endbr64
    push %r12
    mov %edi,%r12d
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    vpcmpeqd %ymm\n,%ymm\n,%ymm\n
    .endr
    test %r12d,%r12d
    jz .Lprobe
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    vpternlogd $255,%zmm\n,%zmm\n,%zmm\n
    .endr
    .irp n,0,1,2,3,4,5,6,7
    kxnorw %k\n,%k\n,%k\n
    .endr
.Lprobe:
    call rx_argon_vector_clear
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    vptest %ymm\n,%ymm\n
    jnz .Lbad
    .endr
    test %r12d,%r12d
    jz .Lgood
    .irp n,0,1,2,3,4,5,6,7
    kmovw %k\n,%eax
    test %eax,%eax
    jnz .Lbad
    .endr
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    vptestmd %zmm\n,%zmm\n,%k1
    kortestw %k1,%k1
    jnz .Lbad
    .endr
.Lgood:
    xor %eax,%eax
    pop %r12
    ret
.Lbad:
    mov $1,%eax
    pop %r12
    ret
.size rx_test_vector_probe,.-rx_test_vector_probe

.globl rx_test_dirty_xmm
.type rx_test_dirty_xmm,@function
rx_test_dirty_xmm:
    endbr64
    pcmpeqd %xmm0,%xmm0
    jmp rx_argon_vector_check_xmm
.size rx_test_dirty_xmm,.-rx_test_dirty_xmm
.section .note.GNU-stack,"",@progbits
