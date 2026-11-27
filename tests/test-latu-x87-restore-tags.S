/* SPDX-License-Identifier: MIT
 * Linux i386 or x86-64 guest. Build with cc -nostdlib -static.
 * Run with LATX_SOFTFPU=2 to test the software tag array.
 */
.text
.globl _start
_start:
    fninit
    xor %ecx, %ecx
next_tag:
    movw %cx, env+8
    fldenv env
    fxsave snap
    /* Each pair other than 11 denotes an occupied physical register. */
    mov %ecx, %eax
    mov $8, %edx
    xor %ebx, %ebx
next_slot:
    mov %eax, %edi
    and $3, %edi
    cmp $3, %edi
    /* CF is set for occupied tags 0, 1 and 2. */
    rcrb $1, %bl
    shr $2, %eax
    dec %edx
    jnz next_slot
    cmpb %bl, snap+4
    jne fail
    frstor env
    fxsave snap
    cmpb %bl, snap+4
    jne fail
    inc %ecx
    cmp $65536, %ecx
    jb next_tag
    xor %edi, %edi
    jmp done
fail:
    mov $1, %edi
done:
#ifdef __x86_64__
    mov $60, %eax
    syscall
#else
    mov %edi, %ebx
    mov $1, %eax
    int $0x80
#endif
.data
.balign 16
env:
    .long 0x037f, 0, 0, 0, 0, 0, 0
    .zero 80
.bss
.balign 16
snap:
    .space 512
.section .note.GNU-stack,"",@progbits
