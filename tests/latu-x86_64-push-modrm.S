/* Check the long register encoding after a pending stack adjustment. */
        .text
        .globl _start
_start:
        mov     %rsp, %rdi
        movabs  $0x123456789abcdef0, %rax
        movabs  $0x10fedcba98765432, %r8
        push    %rax
        .byte   0x41,0xff,0xf0          /* push %r8 */
        .byte   0x66,0xff,0xf0          /* push %ax */
        .byte   0xff,0xf4               /* push pre-instruction %rsp */
        lea     -18(%rdi), %rdx
        cmp     %rdx,(%rsp)
        jne     fail
        cmpw    %ax,8(%rsp)
        jne     fail
        cmp     %r8,10(%rsp)
        jne     fail
        cmp     %rax,18(%rsp)
        jne     fail
        lea     26(%rsp),%rdx
        cmp     %rdi,%rdx
        jne     fail
        xor     %edi,%edi
        jmp     done
fail:
        mov     $1,%edi
done:
        mov     $60,%eax
        syscall
        .section .note.GNU-stack,"",@progbits
