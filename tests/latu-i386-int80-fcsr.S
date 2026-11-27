/* SPDX-License-Identifier: MIT */
/* ELF32 on native x86 and LATU hard-float.  getpid must preserve x87 state. */
.text
.globl _start
_start:
    fninit
    fldl two
    fsqrt
    fstp %st(0)
    mov $20, %eax
    int $0x80
    fnstsw %ax
    and $0x3f, %eax
    cmp $0x20, %eax
    jne failed

    fldcw round_down
    mov $20, %eax
    int $0x80
    fldl one_three_quarters
    fistpl result
    cmpl $1, result
    jne failed
    xor %ebx, %ebx
    jmp done
failed:
    mov $1, %ebx
done:
    mov $1, %eax
    int $0x80

.section .rodata
.p2align 3
two: .double 2.0
one_three_quarters: .double 1.75
round_down: .short 0x077f
.bss
.p2align 2
result: .space 4
.section .note.GNU-stack,"",@progbits
