/* SPDX-License-Identifier: MIT */
/* Build a low-address ELF with cc -m64 -nostdlib -static. */
.text
.globl _start
_start:
    leal value-64(%rip), %r9d
    btsq $36, %r9
    stc
    movq 64(%r9d), %r9
    jnc fail
    cmpq value(%rip), %r9
    jne fail

    leal value+128(%rip), %ebp
    btsq $36, %rbp
    movq -128(%ebp), %rax
    cmpq value(%rip), %rax
    jne fail

    xorl %edi, %edi
    jmp done
fail:
    movl $1, %edi
done:
    movl $60, %eax
    syscall
.data
.balign 8
value:
    .quad 0x915b30774f16ccaa
.section .note.GNU-stack,"",@progbits
