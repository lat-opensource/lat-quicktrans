/* SPDX-License-Identifier: MIT */
/* Build as ELF32 and run with LATX_SOFTFPU=0. */
.text
.globl _start
_start:
    fninit
    /* For these tiny inputs, |2^x - 1| <= |x|. This also permits the
       zero result of LATU's double-precision pow(2, x) - 1 path. */
.irp mode,0,1,2,3
    movw $(0x37f + (\mode << 10)), control
    fldcw control
.irp input,positive,negative
    fldl positive
    fldl \input
    f2xm1
    fabs
    fucomip %st(1), %st
    fstp %st(0)
    jp failed
    ja failed
.endr
.endr
    xor %ebx, %ebx
    jmp done
failed:
    mov $1, %ebx
done:
    mov $1, %eax
    int $0x80

.section .rodata
positive: .quad 0x3bf0000000000000  /* 2^-64 */
negative: .quad 0xbbf0000000000000
.bss
control: .space 2
.section .note.GNU-stack,"",@progbits
