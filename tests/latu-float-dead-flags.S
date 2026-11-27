/* SPDX-License-Identifier: MIT
 * Linux x86-64, masked SSE exceptions, LATX_SOFTFPU=1. A register overwrite of EFLAGS
 * must preserve the floating-point invalid exception and memory access. */
.text
.globl _start
_start:
    ldmxcsr initial(%rip)
    xorps %xmm0,%xmm0
    movss snan(%rip),%xmm1
    jmp dead
dead:
    ucomiss %xmm1,%xmm0
    xor %eax,%eax
    jne fail
    stmxcsr actual(%rip)
    testl $1,actual(%rip)
    jz fail
    ldmxcsr initial(%rip)
    jmp quiet
quiet:
    ucomiss qnan(%rip),%xmm0
    sub %eax,%eax
    stmxcsr actual(%rip)
    testl $1,actual(%rip)
    jne fail
    jmp live
live:
    ucomiss qnan(%rip),%xmm0
    pushfq
    pop %rax
    and $0x45,%eax
    cmp $0x45,%eax
    jne fail
    xor %edi,%edi
    jmp done
fail:
    mov $1,%edi
done:
    mov $60,%eax
    syscall
.data
.balign 4
initial: .long 0x1f80
actual: .long 0
snan: .long 0x7f800001
qnan: .long 0x7fc00001
.section .note.GNU-stack,"",@progbits
