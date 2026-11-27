/* SPDX-License-Identifier: MIT
 * Linux x86-64 guest: cc -nostdlib -static -o probe lats-unary-memory-fault.S
 * All three writes must fault with the original flags and the first byte intact.
 */
.global _start
.text
_start:
    mov $13, %eax               /* rt_sigaction(SIGSEGV, ...) */
    mov $11, %edi
    lea action(%rip), %rsi
    xor %edx, %edx
    mov $8, %r10d
    syscall
    test %rax, %rax
    jne fail
    movw $0x8183, operand(%rip)
    mov $10, %eax               /* mprotect page two read-only */
    lea operand+1(%rip), %rdi
    mov $4096, %esi
    mov $1, %edx
    syscall
    test %rax, %rax
    jne fail
    xor %ebx, %ebx
    lea first(%rip), %r12
    lea second_setup(%rip), %r13
    pushq $0xad7
    popfq
first:
    incw operand(%rip)
    jmp fail
second_setup:
    lea second(%rip), %r12
    lea third_setup(%rip), %r13
    pushq $0xad7
    popfq
second:
    decb operand+1(%rip)
    jmp fail
third_setup:
    lea third(%rip), %r12
    lea done(%rip), %r13
    lea operand(%rip), %rdi
    pushq $0xad7
    popfq
third:
    negq (%rdi)
    jmp fail
done:
    cmp $3, %ebx
    jne fail
    cmpw $0x8183, operand(%rip)
    jne fail
    xor %edi, %edi
    jmp exit
handler:
    cmp %r12, 168(%rdx)         /* saved RIP in ucontext */
    jne fail
    mov 176(%rdx), %eax         /* saved EFLAGS */
    and $0x8d5, %eax
    cmp $0x8d5, %eax
    jne fail
    lea operand+1(%rip), %rax
    cmp %rax, 16(%rsi)          /* siginfo.si_addr */
    jne fail
    incq 128(%rdx)              /* saved RBX: count completed checks */
    mov %r13, 168(%rdx)
    ret
restorer:
    mov $15, %eax
    syscall
fail:
    mov $1, %edi
exit:
    mov $60, %eax
    syscall
.data
.balign 8
action: .quad handler, 0x04000004, restorer, 0
.bss
.balign 4096
.skip 4095
operand: .skip 4097
.section .note.GNU-stack,"",@progbits
