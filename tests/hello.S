; SPDX-License-Identifier: MIT
; Copyright (c) 2026 k!M/pizslacker
.global _start
.text
_start:
    mov $1, %rax        # sys_write
    mov $1, %rdi        # stdout
    lea msg(%rip), %rsi
    mov $18, %rdx
    syscall

    mov $0, %rdi
    mov $60, %rax       # sys_exit
    syscall

.section .rodata
msg:
    .ascii "Hello from ELF64!\n"
