.section .rxc_integrity,"a",@progbits
.balign 16
.globl rx_expected_text_hash
.hidden rx_expected_text_hash
.type rx_expected_text_hash,@object
rx_expected_text_hash:
.zero 160
.size rx_expected_text_hash, .-rx_expected_text_hash
.section .note.GNU-stack,"",@progbits
