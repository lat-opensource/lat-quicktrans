/* SPDX-License-Identifier: MIT */
/* Assemble and link with cc -m32 or -m64 -nostdlib -static.
 * Linux: use the current selector in each far pointer. */
.text
.globl _start
_start:
    movw %fs, pointer+2
    movl $0x12340000, %eax
    lfsw pointer, %ax
    cmpl $0x1234abcd, %eax
    jne failed

    movw %ss, pointer+2
    movl $0x56780000, %eax
    stc
    lssw pointer, %ax
    jnc failed
    cmpl $0x5678abcd, %eax
    jne failed

    xorl %ebx, %ebx
    jmp finish
failed:
    movl $1, %ebx
finish:
#ifdef __x86_64__
    movl %ebx, %edi
    movl $60, %eax
    syscall
#else
    movl $1, %eax
    int $0x80
#endif

.data
.balign 4
pointer:
    .word 0xabcd, 0
.section .note.GNU-stack,"",@progbits
