/* SPDX-License-Identifier: MIT */
/* Build as ELF32. Each output byte is one check (zero means failure). */
.section .text
.globl _start
_start:
    mov $results, %edi
    /* A 128-byte parent frame contains distinct values at each nesting
     * level. Keep the frame and stack in the same 64 KiB for ENTERW. */
    mov $parent, %ebp
    mov $32, %ecx
    mov %ebp, %esi
1:
    sub $4, %esi
    mov %ecx, (%esi)
    loop 1b

.macro enter_check size, level, allocation
    mov $stack, %esp
    mov $parent, %ebp
.if \size == 2
    enterw $\allocation, $\level
.else
    enterl $\allocation, $\level
.endif
    xor %eax, %eax
.if \level
    cmp $(stack - \size * (\level + 1) - \allocation), %esp
.else
    cmp $(stack - \size - \allocation), %esp
.endif
    jne 3f
    cmp $(stack - \size), %ebp
    jne 3f
.if \size == 2
    mov $parent, %edx
    cmp %dx, stack-2
.else
    cmpl $parent, stack-4
.endif
    jne 3f
.if \level
    mov $(stack - \size), %edx
.if \size == 2
    cmp %dx, stack-2*(\level+1)
.else
    cmp %edx, stack-4*(\level+1)
.endif
    jne 3f
.endif
.if \level > 1
    mov $1, %ecx
2:
    mov %ecx, %edx
    imul $-\size, %edx, %edx
.if \size == 2
    movzwl parent(%edx), %esi
    movzwl stack-2(%edx), %ebx
.else
    mov parent(%edx), %esi
    mov stack-4(%edx), %ebx
.endif
    cmp %esi, %ebx
    jne 3f
    inc %ecx
    cmp $\level, %ecx
    jb 2b
.endif
    inc %eax
3:
    stosb
.endm
    enter_check 4, 0, 12
    enter_check 4, 1, 0
    enter_check 4, 3, 28
    enter_check 4, 31, 4096
    enter_check 2, 0, 12
    enter_check 2, 1, 0
    enter_check 2, 3, 28
    enter_check 2, 31, 4096

.macro seg_check seg, size, writable=1
    mov $stack, %esp
    mov %\seg, %cx
.if \size == 2
    pushw %\seg
.else
    pushl %\seg
.endif
    xor %eax, %eax
    cmp $(stack-\size), %esp
    jne 1f
    cmp %cx, (%esp)
    jne 1f
    inc %eax
1:
    stosb
.if \writable
    /* Use the original selector and reset ESP to isolate the pop check. */
    mov $(stack-\size), %esp
    mov %cx, (%esp)
.if \size == 2
    popw %\seg
.else
    popl %\seg
.endif
    xor %eax, %eax
    cmp $stack, %esp
    jne 2f
    mov %\seg, %dx
    cmp %cx, %dx
    jne 2f
    inc %eax
2:
    stosb
.endif
.endm
.irp size,4,2
    seg_check ds, \size
    seg_check es, \size
    seg_check ss, \size
    seg_check cs, \size, 0
    seg_check fs, \size
    seg_check gs, \size
.endr
    /* Use the ModRM encoding, since assemblers normally select 5c. */
    mov $(stack-4), %esp
    movl $(stack-32), (%esp)
    .byte 0x8f, 0xc4
    cmp $(stack-32), %esp
    sete %al
    stosb

    /* The stack increment and signed displacement wrap before the store. */
    mov $(stack-48), %esp
    movl $0x2375ca89, (%esp)
    movl $0, stack-32
    mov $0x8000000d, %eax
    popl 0x7fffffff(%esp,%eax)
    cmpl $0x2375ca89, stack-32
    sete %al
    stosb

    mov %edi, %edx
    sub $results, %edx
    mov $results, %ecx
    mov $1, %ebx
    mov $4, %eax
    int $0x80
    mov $results, %esi
    xor %ebx, %ebx
4:
    lodsb
    cmp $1, %al
    jne 5f
    cmp %esi, %edi
    jne 4b
    jmp 6f
5:
    inc %ebx
6:
    mov $1, %eax
    int $0x80

.section .bss
.p2align 16
.space 4352
parent:
.space 512
stack:
results:
.space 32
.section .note.GNU-stack,"",@progbits
