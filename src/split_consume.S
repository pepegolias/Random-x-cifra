/* BSD-3-Clause. Linux x86-64 SysV. No reconstructed key is stored to memory.
 * All functions consume shares immediately and clear temporary registers.
 * OS register saves, CPU microarchitecture and live privileged inspection
 * are outside the guarantee. These kernels contain no stack accesses/calls.
 */
#if !defined(__x86_64__) || !defined(__linux__)
#error "Key-split kernels require Linux x86-64"
#endif
.text
/* Equality: branches depend only on the public length, never byte values. */
.globl rx_constant_time_equal
.type rx_constant_time_equal,@function
rx_constant_time_equal:
    endbr64
    xorl %eax,%eax
    testq %rdx,%rdx
    jz 2f
1:  movzbl (%rdi),%ecx
    xorb (%rsi),%cl
    orl %ecx,%eax
    incq %rdi
    incq %rsi
    decq %rdx
    jnz 1b
2:  testl %eax,%eax
    sete %al
    movzbl %al,%eax
    xorl %ecx,%ecx
    ret
.size rx_constant_time_equal,.-rx_constant_time_equal

.globl rx_split_add64
.type rx_split_add64,@function
rx_split_add64:
    endbr64
    movq (%rdi),%rax
    xorq (%rsi),%rax
    addq %rdx,%rax
    ret
.size rx_split_add64,.-rx_split_add64

/* out[i] = (share_a[i] XOR share_b[i]) XOR input[i]. */
.globl rx_split_xor
.type rx_split_xor,@function
rx_split_xor:
    endbr64
    testq %r8,%r8
    jz 2f
1:  movzbl (%rsi),%eax
    xorb (%rdx),%al
    xorb (%rcx),%al
    movb %al,(%rdi)
    incq %rsi
    incq %rdx
    incq %rcx
    incq %rdi
    decq %r8
    jnz 1b
2:  xorl %eax,%eax
    ret
.size rx_split_xor,.-rx_split_xor

/* Consume four little-endian shared input bytes in AES G_n.
 * Return the transformed 32-bit word (little-endian byte layout).
 * rdx=Sbox[256], ecx=rc, r8d=n. No untransformed Wi escapes.
 */
.globl rx_split_schedule
.type rx_split_schedule,@function
rx_split_schedule:
    endbr64
    movl (%rdi),%eax
    xorl (%rsi),%eax
    movzbl %al,%r9d
    movzbl (%rdx,%r9),%r10d
    shll $24,%r10d
    shrl $8,%eax
    movzbl %al,%r9d
    movzbl (%rdx,%r9),%r11d
    orl %r11d,%r10d
    shrl $8,%eax
    movzbl %al,%r9d
    movzbl (%rdx,%r9),%r11d
    shll $8,%r11d
    orl %r11d,%r10d
    shrl $8,%eax
    movzbl (%rdx,%rax),%r11d
    shll $16,%r11d
    orl %r11d,%r10d
    bsWap %r8d
    xorl %r8d,%r10d
    xorl %ecx,%r10d
    movl %r10d,%eax
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    xorl %r10d,%r10d
    xorl %r11d,%r11d
    ret
.size rx_split_schedule,.-rx_split_schedule
.section .note.GNU-stack,"",@progbits
