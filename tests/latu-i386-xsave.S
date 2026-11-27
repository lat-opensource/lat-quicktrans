/*
 * SPDX-FileCopyrightText: 2026 LATX Project Authors
 *
 * SPDX-License-Identifier: MIT
 *
 * Build with as --32 and ld -m elf_i386. Requires XSAVEOPT and XCR0[2:0].
 */
.section .text
.globl _start
_start:
    mov $1, %eax
    cpuid
    and $0x1c000000, %ecx
    cmp $0x1c000000, %ecx
    jne skip
    xor %ecx, %ecx
    xgetbv
    and $7, %eax
    cmp $7, %eax
    jne skip
    mov $0xd, %eax
    mov $1, %ecx
    cpuid
    test $1, %eax
    jz skip

    fld1
    ldmxcsr round_up
    movdqa pattern, %xmm7
    mov $3, %eax
    xor %edx, %edx
    xsaveopt original

    fninit
    fldz
    ldmxcsr nearest
    pxor %xmm7, %xmm7
    mov $1, %eax
    xrstor original
    fstpl observed
    stmxcsr mxcsr
    cmpl $0x3ff00000, observed+4
    jne fail
    cmpl $0x1f80, mxcsr
    jne fail
    movd %xmm7, %ecx
    test %ecx, %ecx
    jne fail

    mov $2, %eax
    xrstor original
    movd %xmm7, %ecx
    cmp $0x11223344, %ecx
    jne fail
    stmxcsr mxcsr
    cmpl $0x5f84, mxcsr
    jne fail

    /* One restore followed by a save must retain the high half of YMM7. */
    movl $4, original+512
    movl $0x619a4fa1, original+576+16*7+12
    mov $4, %eax
    xrstor original
    pushal
    xor %eax, %eax
    cpuid
    popal
    xsave restored
    cmpl $0x619a4fa1, restored+576+16*7+12
    jne fail

    /* Saved x87 and SSE exception flags retain their separate origins. */
    fninit
    ldmxcsr nearest
    fld1
    fldz
    fdivrp %st, %st(1)
    mov $3, %eax
    xor %edx, %edx
    xsave restored
    testl $4, restored+24
    jnz fail

    fninit
    ldmxcsr nearest
    movss one, %xmm0
    xorps %xmm1, %xmm1
    divss %xmm1, %xmm0
    xsave restored
    testw $4, restored+2
    jnz fail

    xor %ebx, %ebx
    jmp done
fail:
    mov $1, %ebx
    jmp done
skip:
    mov $77, %ebx
done:
    mov $1, %eax
    int $0x80

.section .data
.balign 16
pattern: .long 0x11223344, 1, 2, 3
round_up: .long 0x5f84
nearest: .long 0x1f80
one: .long 0x3f800000
.section .bss
.balign 64
original: .skip 4096
restored: .skip 4096
observed: .skip 8
mxcsr: .skip 4
.section .note.GNU-stack,"",@progbits
