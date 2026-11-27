/* SPDX-License-Identifier: MIT
 * Linux x86-64: cc -nostdlib -static -o probe lats-carry-memory-retry.S
 * Check the fault context, make page two writable, and retry the same PC.
 */
.text
.globl _start
_start:
    mov $13, %eax
    mov $11, %edi
    lea action(%rip), %rsi
    xor %edx, %edx
    mov $8, %r10d
    syscall
    test %eax, %eax
    jne fail

    movw $0x8183, operand(%rip)
    lea first(%rip), %r12
    call protect
    pushq $0xad7
    popfq
first:
    adcw $-3, operand(%rip)
    cmpw $0x8181, operand(%rip)
    jne fail

    movw $0x8183, operand(%rip)
    lea second(%rip), %r12
    call protect
    lea operand(%rip), %rdi
    mov $4, %edx
    pushq $0xad7
    popfq
second:
    sbbw %dx, (%rdi)
    cmpw $0x817e, operand(%rip)
    jne fail
    cmpl $2, faults(%rip)
    jne fail
    xor %edi, %edi
    jmp exit
protect:
    mov $1, %edx
    jmp perms
handler:
    cmp %r12, 168(%rdx)      /* ucontext: RIP */
    jne fail
    mov 176(%rdx), %eax      /* ucontext: RFLAGS */
    and $0x8d5, %eax
    cmp $0x8d5, %eax
    jne fail
    lea operand+1(%rip), %rax
    cmp %rax, 16(%rsi)       /* siginfo: faulting address */
    jne fail
    cmpw $0x8183, operand(%rip)
    jne fail
    incl faults(%rip)
    mov $3, %edx
perms:
    mov $10, %eax            /* mprotect(page two, 4096, prot) */
    lea operand+1(%rip), %rdi
    mov $4096, %esi
    syscall
    test %eax, %eax
    jne fail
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
faults: .long 0
.bss
.balign 4096
.skip 4095
operand: .skip 4097
.section .note.GNU-stack,"",@progbits
