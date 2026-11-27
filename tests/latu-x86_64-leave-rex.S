/* SPDX-License-Identifier: MIT */
/* Linux x86-64. LEAVE with REX.W after 66 uses a full-width frame.
 * Build with as --64 and ld. Exit 0 means both prefix orders passed.
 */
.globl _start
.text
_start:
    leaq frame(%rip), %rbp
    .byte 0x66, 0x48, 0xc9
    leaq frame+8(%rip), %rax
    cmpq %rax, %rsp
    jne failed
    cmpq frame(%rip), %rbp
    jne failed

    leaq frame(%rip), %rbp
    .byte 0x48, 0x66, 0xc9
    leaq frame+2(%rip), %rax
    cmpq %rax, %rsp
    jne failed
    leaq frame(%rip), %rax
    movw frame(%rip), %ax
    cmpq %rax, %rbp
    jne failed
    xorl %edi, %edi
    jmp exit
failed:
    movl $1, %edi
exit:
    movl $60, %eax
    syscall
.data
.balign 8
frame:
    .quad 0x302416bef7761a9d
.section .note.GNU-stack,"",@progbits
