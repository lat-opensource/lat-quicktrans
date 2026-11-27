/* SPDX-License-Identifier: MIT
 * Linux x86-64. IDIV faults on its divisor. CDQ/CQO has already
 * sign-extended the dividend when the handler inspects the context.
 * Build with -DWIDE=0 and -DWIDE=1. */
.text
.globl _start
_start:
    mov $13,%eax
    mov $11,%edi
    lea action(%rip),%rsi
    xor %edx,%edx
    mov $8,%r10d
    syscall
    test %rax,%rax
    jne fail
    xor %edi,%edi
    xor %edx,%edx
    mov $-8,%rax
    jmp divide
divide:
#if WIDE
    cqto
fault:
    idivq (%rdi)
#else
    cltd
fault:
    idivl (%rdi)
#endif
fail:
    mov $1,%edi
    jmp quit
handler:
    lea fault(%rip),%rax
    cmp %rax,168(%rdx)          /* REG_RIP */
    jne fail
#if WIDE
    mov $-1,%rax
#else
    mov $-1,%eax
#endif
    cmp %rax,136(%rdx)          /* REG_RDX */
    jne fail
    xor %edi,%edi
quit:
    mov $60,%eax
    syscall
restorer:
    mov $15,%eax
    syscall
.section .rodata
.balign 8
action: .quad handler,0x04000004,restorer,0
.section .note.GNU-stack,"",@progbits
