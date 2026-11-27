/* SPDX-License-Identifier: MIT */
/* Linux i386. A faulting LEAVE must preserve ESP and EBP for the signal handler.
 * Build with as --32 and ld -m elf_i386. Exit 0 means the check passed.
 */
.globl _start
.text
_start:
    movl %esp, saved_sp
    movl $186, %eax            /* sigaltstack */
    movl $alt_stack, %ebx
    xorl %ecx, %ecx
    int $0x80
    testl %eax, %eax
    jne failed
    movl $174, %eax            /* rt_sigaction */
    movl $11, %ebx             /* SIGSEGV */
    movl $action, %ecx
    xorl %edx, %edx
    movl $8, %esi
    int $0x80
    testl %eax, %eax
    jne failed
    xorl %ebp, %ebp            /* The unmapped null frame causes the read fault. */
faulting_leave:
    leave
failed:
    movl $1, %ebx
    jmp exit
handler:
    movl 8(%esp), %ecx        /* siginfo_t */
    cmpl $0, 12(%ecx)         /* si_addr */
    jne failed
    movl 12(%esp), %edx       /* ucontext_t */
    cmpl $faulting_leave, 76(%edx)
    jne failed
    cmpl $0, 44(%edx)         /* REG_EBP */
    jne failed
    movl saved_sp, %ecx
    cmpl %ecx, 48(%edx)       /* REG_ESP */
    jne failed
    xorl %ebx, %ebx
exit:
    movl $1, %eax
    int $0x80
restorer:
    movl $173, %eax           /* rt_sigreturn */
    int $0x80
.data
.balign 4
action:
    .long handler, 0x0c000004, restorer  /* SA_ONSTACK | SA_RESTORER | SA_SIGINFO */
    .quad 0
alt_stack:
    .long alternate, 0, 16384
.bss
.balign 16
alternate:
    .space 16384
saved_sp:
    .long 0
.section .note.GNU-stack,"",@progbits
