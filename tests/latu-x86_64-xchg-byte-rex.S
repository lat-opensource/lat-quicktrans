/* Build with cc -m64 -nostdlib -static; exit zero on success. */
        .text
        .globl _start
_start:
        leaq    cell(%rip), %rax
        movabsq $0x3276549810ab3491, %rbx
        /* REX.W + 86 exchanges BL with one byte of memory. */
        .byte   0x48, 0x86, 0x18
        cmpl    $0x71563491, cell(%rip)
        jne     fail
        movabsq $0x3276549810ab3478, %rcx
        cmpq    %rcx, %rbx
        jne     fail

        movabsq $0xa8735241bcdecc80, %r8
        /* REX.W and REX.R select the byte in R8. */
        .byte   0x4c, 0x86, 0x00
        cmpl    $0x71563480, cell(%rip)
        jne     fail
        movabsq $0xa8735241bcdecc91, %rcx
        cmpq    %rcx, %r8
        jne     fail

        /* Register byte forms ignore W and preserve both upper portions. */
        .byte   0x4c, 0x86, 0xc3       /* xchg %r8b,%bl */
        cmpb    $0x91, %bl
        jne     fail
        cmpb    $0x78, %r8b
        jne     fail

        /* The adjacent opcode still honors REX.W. */
        xchgq   %rbx, %r8
        movabsq $0xa8735241bcdecc78, %rcx
        cmpq    %rcx, %rbx
        jne     fail
        xorl    %edi, %edi
        jmp     exit
fail:
        movl    $1, %edi
exit:
        movl    $60, %eax
        syscall

        .data
cell:   .long   0x71563478
        .section .note.GNU-stack,"",@progbits
