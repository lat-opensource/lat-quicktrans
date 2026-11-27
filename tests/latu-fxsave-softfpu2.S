/* SPDX-License-Identifier: MIT
 * Build as a freestanding Linux i386 or x86-64 guest. On LATU run with
 * LATX_SOFTFPU=2 and LATX_SOFTFPU_FAST=0.
 */

.text
.global _start

.macro check_flags op, lhs, rhs, prior, raised
    movl $(0x1f80 | \prior), seed
    ldmxcsr seed
    movl $\lhs, %eax
    movd %eax, %xmm0
    movl $\rhs, %eax
    movd %eax, %xmm1
    \op %xmm1, %xmm0

    /* Capture the result before STMXCSR can synchronize the pending flags. */
    movl $(image - 64), %eax
    .byte 0x0f, 0xae, 0x40, 0x40
    cmpl $(0x1f80 | \prior | \raised), image+24
    jne failed
#ifdef __x86_64__
    .byte 0x48, 0x0f, 0xae, 0x40, 0x40
    cmpl $(0x1f80 | \prior | \raised), image+24
    jne failed
#endif
    stmxcsr observed
    cmpl $(0x1f80 | \prior | \raised), observed
    jne failed
.endm

_start:
    fninit
    check_flags divss, 0, 0, 0x02, 0x01
    check_flags divss, 0x3f800000, 0, 0x00, 0x04
    check_flags mulss, 0x7f7fffff, 0x40000000, 0x02, 0x28
    check_flags mulss, 0x00800000, 0x3e99999a, 0x01, 0x30
    check_flags divss, 0x3f800000, 0x40400000, 0x10, 0x20
    xorl %ebx, %ebx
    jmp done
failed:
    movl $1, %ebx
done:
#ifdef __x86_64__
    movl %ebx, %edi
    movl $60, %eax
    syscall
#else
    movl $1, %eax
    int $0x80
#endif

.bss
.p2align 4
image: .skip 512
seed: .skip 4
observed: .skip 4
.section .note.GNU-stack,"",@progbits
