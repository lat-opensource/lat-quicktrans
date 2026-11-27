/* SPDX-License-Identifier: MIT */
/* Build as ELF32 and run with LATX_SOFTFPU=0. */
.text
.globl _start
_start:
    mov $vectors, %esi
    mov $3, %ecx
next:
    fninit
    fldl (%esi)
    fnstsw %ax
    and $1, %eax
    cmpb 10(%esi), %al
    jne failed
    fstpt result
    /* The payload bit moves left 11 places in the extended significand. */
    cmpl $0x800, result
    jne failed
    cmpl $0xc0000000, result+4
    jne failed
    movw 8(%esi), %ax
    cmpw %ax, result+8
    jne failed
    add $12, %esi
    dec %ecx
    jnz next
    xor %ebx, %ebx
    jmp done
failed:
    mov $1, %ebx
done:
    mov $1, %eax
    int $0x80

.section .rodata
.p2align 3
vectors:
    /* Binary64 input, extended sign/exponent, expected invalid flag, padding. */
    .quad 0x7ff0000000000001
    .short 0x7fff
    .byte 1, 0
    .quad 0xfff0000000000001
    .short 0xffff
    .byte 1, 0
    .quad 0xfff8000000000001
    .short 0xffff
    .byte 0, 0

.bss
.p2align 2
result: .space 10
.section .note.GNU-stack,"",@progbits
