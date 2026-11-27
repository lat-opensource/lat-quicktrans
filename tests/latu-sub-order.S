/* SPDX-License-Identifier: MIT
 * On signed overflow JL compares the original operands. A write to EAX
 * clears its high half. Equal source and destination have one input value. */
.text
.globl _start
_start:
    movabs $0x8000000000000000,%rax
    mov $1,%ebx
    jmp signed_order
signed_order:
    sub %rbx,%rax
    jl signed_taken
    jmp fail
signed_taken:
    jno fail
    cmp $-1,%rax
    jle fail
    mov $-1,%rax
    jmp alias_order
alias_order:
    sub %eax,%eax
    jb fail
    jne fail
    test %rax,%rax
    jne fail
    xor %edi,%edi
    jmp quit
fail:
    mov $1,%edi
quit:
    mov $60,%eax
    syscall
.section .note.GNU-stack,"",@progbits
