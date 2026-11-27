/* SPDX-License-Identifier: MIT */
/* as --32 -o addr.o addr.S && ld -m elf_i386 -o addr addr.o */
.section .data
.align 4
desc: .long -1, buffer, 0xfffff, 0x51
.section .bss
.align 16
buffer: .skip 65536
.section .text
.globl _start
_start:
    mov $243,%eax                /* set_thread_area */
    mov $desc,%ebx
    int $0x80
    test %eax,%eax
    jne fail
    mov desc,%eax
    shl $3,%eax
    or $3,%eax
    mov %eax,%gs
    mov %eax,%es
    movl $0x81765342,buffer+35
    mov $0xaabb0010,%ebx
    mov $0xccdd0013,%esi
    mov %gs:(%bx,%si),%eax
    cmp $0x81765342,%eax
    jne fail
    mov $0xeebe000e,%ebp
    mov %gs:2(%bp,%si),%eax
    cmp $0x81765342,%eax
    jne fail
    mov %gs:0x23,%eax           /* addr32 control */
    cmp $0x81765342,%eax
    jne fail
    addr16 mov %gs:0x23,%eax
    cmp $0x81765342,%eax
    jne fail
    addr16 mov %eax,%gs:0x53
    cmpl $0x81765342,buffer+0x53
    jne fail
    mov $0x2311ffff,%ebx
    mov $0x24,%eax
    .byte 0x65,0x67,0xd7         /* GS:[(BX + AL) & 65535] */
    cmp $0x42,%eax
    jne fail
    mov $0x7373ffff,%esi
    mov $0x1717ffff,%edi
    mov $0xabcd0002,%ecx
    movb $0x55,buffer+65535
    movb $0x28,buffer
    cld
    .byte 0x65,0x67,0xf3,0xa4   /* rep movsb, GS:SI -> ES:DI */
    cmpl $0x73730001,%esi
    jne fail
    cmpl $0x17170001,%edi
    jne fail
    cmpl $0xabcd0000,%ecx
    jne fail
    std
    mov $0x17170000,%edi
    mov $0xabcd0002,%ecx
    mov $0x46,%eax
    addr16 rep stosb
    cld
    cmpb $0x46,buffer
    jne fail
    cmpb $0x46,buffer+65535
    jne fail
    cmpl $0x1717fffe,%edi
    jne fail
    cmpl $0xabcd0000,%ecx
    jne fail
    addr16 rep stosb             /* high ECX alone must not start a loop */
    cmpl $0x1717fffe,%edi
    jne fail
    jcxz scan_es
    jmp fail
scan_es:
    /* SCAS uses the nonzero ES base; EDI remains a segment offset. */
    movl $0x22656511,buffer+40
    mov $0x65,%eax
    mov $41,%edi
    scasb
    jne fail
    cmp $42,%edi
    jne fail
    mov $3,%ecx
    std
    repe scasb
    cld
    je fail
    cmp $39,%edi
    jne fail
    test %ecx,%ecx
    jz success
fail:
    mov $1,%ebx
    jmp done
success:
    xor %ebx,%ebx
done:
    mov $1,%eax
    int $0x80
.section .note.GNU-stack,"",@progbits
