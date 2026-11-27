/* SPDX-License-Identifier: MIT
 * Build as ELF32 for the i386 translator or as ELF64 to enter compatibility
 * mode before executing the same instruction bytes. */
.text
.globl _start
_start:
#ifdef __x86_64__
    mov $stack_top, %esp
    pushq $0x23
    pushq $compat
    lretq
.code32
compat:
#endif
.macro check opcode, radix, input, result, flags
    movl $\input, %eax
    /* Seed a different set of flags before each instruction. */
    cmpl %eax, %eax
    .byte \opcode, \radix
    pushfl
    popl %edx
    andl $0xc4, %edx
    cmpl $\flags, %edx
    jne failed
    cmpl $\result, %eax
    jne failed
.endm

    /* Preserve the upper half of EAX. Only SF, ZF and PF are defined. */
    check 0xd5, 10, 0x83920176, 0x83920080, 0x80
    check 0xd5, 10, 0x83921a00, 0x83920004, 0
    check 0xd5,  0, 0x8392ff00, 0x83920000, 0x44
    check 0xd5,255, 0x83920104, 0x83920003, 4
    check 0xd4, 10, 0x8392ff27, 0x83920309, 4
    check 0xd4, 10, 0x8392ff28, 0x83920400, 0x44
    check 0xd4,255, 0x8392ff80, 0x83920080, 0x80

    xor %ebx, %ebx
    jmp done
failed:
    mov $1, %ebx
done:
#ifdef __x86_64__
    pushl $0x33
    pushl $long_done
    lret
.code64
long_done:
    mov %ebx, %edi
    mov $60, %eax
    syscall
.bss
.balign 16
    .skip 4096
stack_top:
#else
    mov $1, %eax
    int $0x80
#endif
.section .note.GNU-stack,"",@progbits
