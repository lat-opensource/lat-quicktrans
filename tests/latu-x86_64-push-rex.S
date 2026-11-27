/* Check both orders of 66 and REX.W, including immediate length. */
        .text
        .globl _start
_start:
        mov     %rsp,%rdi
        movabs  $0x123456789abcdef0,%rax
        .byte   0x48,0x66,0x50                  /* push %ax */
        .byte   0x66,0x48,0xff,0xf0             /* push %rax */
        .byte   0x66,0x48,0x68,0x34,0x12,0x90,0x90
        mov     $-1869606348,%rcx
        cmp     %rcx,(%rsp)
        jne     fail
        cmp     %rax,8(%rsp)
        jne     fail
        cmp     %ax,16(%rsp)
        jne     fail
        lea     18(%rsp),%rcx
        cmp     %rdi,%rcx
        jne     fail
        xor     %edi,%edi
        jmp     done
fail:
        mov     $1,%edi
done:
        mov     $60,%eax
        syscall
        .section .note.GNU-stack,"",@progbits
