/* glibc x86-64 fetestexcept combines FNSTSW and STMXCSR.
 * Build with cc -nostdlib -static. The exit code identifies the failed check. */
.bss
.p2align 2
mxcsr: .skip 4

.text
.global _start
_start:
    movabs $0x0010000000000000, %rax
    movq %rax, %xmm0
    mulsd %xmm0, %xmm0              /* Underflow and inexact. */
    stmxcsr mxcsr(%rip)
    orl $0x2000, mxcsr(%rip)        /* Only change rounding to downward. */
    ldmxcsr mxcsr(%rip)
    stmxcsr mxcsr(%rip)
    mov $1, %edi
    mov mxcsr(%rip), %ecx
    and $0x6000, %ecx
    cmp $0x2000, %ecx
    jne .Lexit
    fnstsw %ax
    or mxcsr(%rip), %eax
    and $0x3d, %eax
    cmp $0x30, %eax
    jne .Lexit

    /* Clear both halves of the floating-point environment. */
    fnclex
    andl $~0x3f, mxcsr(%rip)
    ldmxcsr mxcsr(%rip)
    mov $2, %edi
    fnstsw %ax
    stmxcsr mxcsr(%rip)
    or mxcsr(%rip), %eax
    test $0x3d, %eax
    jne .Lexit

    /* Loading MXCSR cannot set an x87 exception. */
    orl $4, mxcsr(%rip)
    ldmxcsr mxcsr(%rip)
    mov $3, %edi
    fnstsw %ax
    test $0x3f, %eax
    jne .Lexit
    stmxcsr mxcsr(%rip)
    testl $4, mxcsr(%rip)
    jz .Lexit

    xor %edi, %edi
.Lexit:
    mov $60, %eax
    syscall
.section .note.GNU-stack,"",@progbits
