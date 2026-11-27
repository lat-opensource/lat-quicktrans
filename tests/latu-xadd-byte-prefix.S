/* Build with cc -m32 or -m64 -nostdlib -static; exit zero on success. */
#ifdef __x86_64__
#define SLOT %rbx
#define ACC %rax
#else
#define SLOT %ebx
#define ACC %eax
#endif

        .text
        .globl _start
_start:
        movl    $cell+1, %ebx
        .macro  check_byte locked
        movl    $0xaa01815a, cell
        movl    $0x12347f56, %eax
        /* An operand-size override does not widen opcode 0F C0. */
        .byte   0x66
        .if     \locked
        .byte   0xf0
        .endif
        xaddb   %ah, (SLOT)
        jnc     fail
        jnz     fail
        cmpl    $0x12348156, %eax
        jne     fail
        cmpl    $0xaa01005a, cell
        jne     fail
        .endm

        check_byte 0
        check_byte 1

        /* The low byte is both the source and part of the memory address. */
        movl    $0xaabb7f11, cell
        movl    $cell+1, %eax
        movl    %eax, %edx
        xaddb   %al, (ACC)
        jno     fail
        jc      fail
        movb    $0x7f, %dl
        cmpl    %edx, %eax
        jne     fail
        cmpl    $0xaabb8011, cell
        jne     fail

        /* The 66 prefix still selects a word for opcode 0F C1. */
        movl    $cell, %ebx
        movl    $0xaa010205, cell
        movl    $0x12340010, %eax
        lock xaddw %ax, (SLOT)
        cmpl    $0x12340205, %eax
        jne     fail
        cmpl    $0xaa010215, cell
        jne     fail
        xorl    %ebx, %ebx
        jmp     exit
fail:
        movl    $1, %ebx
exit:
        movl    $1, %eax
        int     $0x80

        .data
        .balign 256
cell:   .long   0
        .section .note.GNU-stack,"",@progbits
