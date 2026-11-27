/* A faulting scalar store must leave its writable prefix untouched. */
        .text
        .globl _start
_start:
        mov     $13,%eax                /* rt_sigaction */
        mov     $11,%edi
        lea     action(%rip),%rsi
        xor     %edx,%edx
        mov     $8,%r10d
        syscall
        test    %rax,%rax
        jne     fail
        lea     second_page(%rip),%rdi
        mov     $1,%edx                 /* PROT_READ */
        call    protect
        movabs  $0x8877665544332211,%rax
target:
        mov     %rax,second_page-3(%rip)
        cmpq    $1,handled(%rip)
        jne     fail
        cmp     %rax,second_page-3(%rip)
        jne     fail
        xor     %edi,%edi
        jmp     exit
handler:
        lea     second_page(%rip),%rax
        cmp     %rax,16(%rsi)           /* siginfo.si_addr */
        jne     fail
        lea     target(%rip),%rax
        cmp     %rax,168(%rdx)          /* ucontext RIP */
        jne     fail
        cmpl    $0x5a5a5a5a,second_page-4(%rip)
        jne     fail
        incq    handled(%rip)
        lea     second_page(%rip),%rdi
        mov     $3,%edx
        jmp     protect
protect:
        mov     $10,%eax
        mov     $65536,%esi
        syscall
        test    %rax,%rax
        jne     fail
        ret
restorer:
        mov     $15,%eax
        syscall
fail:
        mov     $1,%edi
exit:
        mov     $60,%eax
        syscall
        .data
action:
        .quad   handler,0x04000004,restorer,0
handled:
        .quad   0
        .balign 65536
        .fill   65536,1,0x5a
second_page:
        .fill   65536,1,0x5a
        .section .note.GNU-stack,"",@progbits
