/* SPDX-License-Identifier: MIT
 * Run in 64-bit CPL0. Link with LATS system/boot.S and kernel.ld
 * using --defsym=main=test_system_mov. isa-debug-exit returns 3 on success.
 * In an ordinary block or a nested guest without an active intercept, all bytes from mov_begin to mov_end must translate
 * together. The markers also allow a host fixture to check the TB extent.
 */
.text
.globl test_system_mov, mov_begin, mov_end
test_system_mov:
    lgdt test_gdtr(%rip)
    jmp mov_begin
mov_begin:
    mov $8, %eax
    stc
    mov %ax, %fs
    movl %fs:marker-0x1000(%rip), %ebx
    mov %ax, %gs
    movl %gs:marker-0x1000(%rip), %ecx
    movw selector(%rip), %fs
    movl %fs:marker-0x2000(%rip), %edx
    movw selector(%rip), %gs
    movl %gs:marker-0x2000(%rip), %esi
    mov %cr0, %r8
    mov %cr2, %r9
    mov %cr3, %r10
    mov %cr4, %r11
    mov %cr8, %r12
mov_end:
    jnc fail
    cmp marker(%rip), %ebx
    jne fail
    cmp %ebx, %ecx
    jne fail
    cmp %ebx, %edx
    jne fail
    cmp %ebx, %esi
    jne fail
    /* 64-bit paged protected mode requires CR0.PG and CR4.PAE. */
    bt $31, %r8
    jnc fail
    bt $5, %r11
    jnc fail
    mov $1, %eax
    jmp finish
fail:
    mov $2, %eax
finish:
    outl %eax, $0xf4
    hlt
.p2align 3
test_gdt:
    .quad 0, 0x00cf93001000ffff, 0x00cf93002000ffff
test_gdtr:
    .word test_gdtr - test_gdt - 1
    .quad test_gdt
selector: .word 16
marker: .long 0x31425926
