/* SPDX-License-Identifier: MIT
 * Linux x86-64. The handler must see comparison flags at the faulting
 * load. Returning retries the load and reaches the original JE target. */
.text
.globl _start
_start:
    mov $13,%eax                  /* rt_sigaction(SIGSEGV, ...) */
    mov $11,%edi
    lea action(%rip),%rsi
    xor %edx,%edx
    mov $8,%r10d
    syscall
    test %rax,%rax
    jne fail
    mov $10,%eax                  /* mprotect(page, 64K, PROT_NONE) */
    lea page(%rip),%rdi
    mov $65536,%esi
    xor %edx,%edx
    syscall
    test %rax,%rax
    jne fail
    xor %r15d,%r15d
    xorps %xmm0,%xmm0
    or $1,%eax                   /* Deliberately leave ZF clear. */
    jmp compare
compare:
    ucomiss %xmm0,%xmm0
load:
#ifdef FAULT_ON_OVERWRITE
    xor %ecx,(%rdi)              /* An ALU memory write may fault before replacing flags. */
    jmp equal
#else
    mov (%rdi),%ecx
#ifdef OVERWRITE_AFTER_LOAD
    xor %eax,%eax
#endif
    je equal
#endif
fail:
    mov $1,%edi
    jmp quit
equal:
    cmp $1,%r15d                 /* The handler actually ran once. */
    jne fail
    xor %edi,%edi
quit:
    mov $60,%eax
    syscall
handler:
    lea load(%rip),%rax
    cmp %rax,168(%rdx)           /* ucontext: REG_RIP */
    jne fail
    mov 176(%rdx),%eax           /* REG_EFL: ZF=1, CF=PF=0 */
    and $0x45,%eax
    cmp $0x40,%eax
    jne fail
    incq 96(%rdx)                /* REG_R15 in the resumed context */
    mov $10,%eax
    lea page(%rip),%rdi
    mov $65536,%esi
    mov $3,%edx
    syscall
    test %rax,%rax
    jne fail
    ret
restorer:
    mov $15,%eax
    syscall
.section .rodata
.balign 8
action: .quad handler,0x04000004,restorer,0
.bss
.balign 65536
page: .skip 65536
.section .note.GNU-stack,"",@progbits
