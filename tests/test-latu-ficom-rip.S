/* Build with cc -nostdlib -static. Two adjacent FICOMs may share the
 * soft-float context. Small signed integers must not set the denormal
 * operand flag when their bit patterns resemble subnormal floats. */
#if defined(__x86_64__)
# define MEM(name) name(%rip)
#else
# define MEM(name) name
#endif

.section .rodata
.balign 4
one:    .long 1
two:    .long 2
minus:  .long -1

.text
.global _start
_start:
    fninit
    fld1

    /* Equality, greater-than and less-than after signed reads. */
    ficoml MEM(minus)
    ficoms MEM(one)
    fnstsw %ax
    and $0x4543, %eax
    cmp $0x4000, %eax
    jne .Lfail

    ficoms MEM(two)
    ficoml MEM(minus)
    fnstsw %ax
    test $0x4543, %eax
    jnz .Lfail

    ficoml MEM(one)
    ficoms MEM(two)
    fnstsw %ax
    and $0x4543, %eax
    cmp $0x0100, %eax
    jne .Lfail
    xor %ebx, %ebx
    jmp .Lexit
.Lfail:
    mov $1, %ebx
.Lexit:
#if defined(__x86_64__)
    mov %ebx, %edi
    mov $60, %eax
    syscall
#else
    mov $1, %eax
    int $0x80
#endif
.section .note.GNU-stack,"",@progbits
