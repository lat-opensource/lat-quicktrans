/* SPDX-License-Identifier: MIT */
/* Build as ELF32 and run with LATX_SOFTFPU=2, LATX_SOFTFPU_FAST=-1. */
.text
.globl _start
_start:
    fninit
    fxsave image
.irp x87,0,1,2,3
.irp sse,0,1,2,3
    movw $(0x37f + (\x87 << 10)), image
    movl $(0x1f80 + (\sse << 13)), image+24
    fxrstor image
    /* Each absolute sum is halfway between adjacent single-precision values. */
    flds one
    fadds half_ulp
    fstps result
.if \x87 == 2
    cmpl $0x3f800001, result
.else
    cmpl $0x3f800000, result
.endif
    jne failed
    movss one, %xmm0
    addss half_ulp, %xmm0
    movd %xmm0, %eax
.if \sse == 2
    cmp $0x3f800001, %eax
.else
    cmp $0x3f800000, %eax
.endif
    jne failed
    flds minus_one
    fadds minus_half_ulp
    fstps result
.if \x87 == 1
    cmpl $0xbf800001, result
.else
    cmpl $0xbf800000, result
.endif
    jne failed
    movss minus_one, %xmm0
    addss minus_half_ulp, %xmm0
    movd %xmm0, %eax
.if \sse == 1
    cmp $0xbf800001, %eax
.else
    cmp $0xbf800000, %eax
.endif
    jne failed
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
one:            .long 0x3f800000
half_ulp:       .long 0x33800000
minus_one:      .long 0xbf800000
minus_half_ulp: .long 0xb3800000
.bss
.p2align 4
image: .space 512
result: .space 4
.section .note.GNU-stack,"",@progbits
