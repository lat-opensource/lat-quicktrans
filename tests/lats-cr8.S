/* SPDX-License-Identifier: MIT
 * Exercise all sixteen task priorities using ordinary and extended GPRs.
 * Link with LATS tests/tcg/x86_64/system/boot.S and kernel.ld, using
 * --defsym=main=test_cr8 when building a standalone kernel. Success writes
 * 1 to isa-debug-exit (host status 3), mismatch writes 2 (host status 5).
 */
.text
.globl test_cr8
test_cr8:
    mov %cr8, %r11
    mov $15, %ecx
1:
    mov %rcx, %cr8
    mov $-1, %r12
    mov %cr8, %r12
    cmp %rcx, %r12
    jne 2f
    mov %r12, %cr8
    mov %cr8, %rax
    cmp %rcx, %rax
    jne 2f
    dec %ecx
    jns 1b
    /* The read can share a block with JNC; JC is the successor of the write. */
    stc
    mov %cr8, %rax
    jnc 2f
    clc
    mov %r11, %cr8
    jc 2f
    mov $1, %eax
    jmp 3f
2:
    mov $2, %eax
3:
    outl %eax, $0xf4
    hlt

/* The fixture supplies a pending virtual interrupt at priority zero. */
.globl test_cr8_masked
test_cr8_masked:
    mov $15, %eax
    mov %rax, %cr8
    mov %cr8, %r12
    cmp %rax, %r12
    jne 2b
    mov $1, %eax
    jmp 3b
