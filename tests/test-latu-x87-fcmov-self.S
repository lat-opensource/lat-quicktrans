/* SPDX-License-Identifier: MIT
 * Linux i386/x86-64 guest. Build with cc -nostdlib -static.
 * Run with LATX_SOFTFPU=2 to exercise the software x87 register stack.
 */
#ifdef __x86_64__
#define SP %rsp
#else
#define SP %esp
#endif

.text
.global _start
_start:
    mov $1, %edi
    fninit
    fld1
    stc
    fcmovb %st(0), %st
    clc
    fcmovb %st(0), %st
    fnstsw %ax
    cmp $0x3800, %ax
    jne exit
    sub $16, SP
    fstpl (SP)
    cmpl $0x3ff00000, 4(SP)
    jne exit
    cmpl $0, (SP)
    jne exit

    /* An empty stack raises the masked stack fault for either condition. */
    mov $2, %edi
    fninit
    stc
    fcmovb %st(0), %st
    fnstsw %ax
    and $0x0241, %eax
    cmp $0x41, %eax
    jne exit
    mov $3, %edi
    fninit
    clc
    fcmovb %st(0), %st
    fnstsw %ax
    and $0x0241, %eax
    cmp $0x41, %eax
    jne exit
    xor %edi, %edi
exit:
#ifdef __x86_64__
    mov $60, %eax
    syscall
#else
    mov %edi, %ebx
    mov $1, %eax
    int $0x80
#endif
.section .note.GNU-stack,"",@progbits
