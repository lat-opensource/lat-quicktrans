/* SPDX-License-Identifier: MIT
 * 64-bit protected mode. Each restored x87 environment has TOP=7.
 * The instruction immediately after the restore must see the new state.
 * isa-debug-exit returns 15 on success, 17 on failure.
 */
.text
.globl test_fallthrough_x87
test_fallthrough_x87:
    sub $128, %rsp
    .macro check_env prefix
    fninit
    fld1
    \prefix fnstenv (%rsp)
    fninit
    \prefix fldenv (%rsp)
    fnstsw %ax
    and $0x3800, %eax
    cmp $0x3800, %eax
    jne 1f
    .endm
    .macro check_regs prefix
    fninit
    fld1
    \prefix fnsave (%rsp)
    \prefix frstor (%rsp)
    fistpl (%rsp)
    cmpl $1, (%rsp)
    jne 1f
    .endm
    check_env
    check_env data16
    check_regs
    check_regs data16
    mov $7, %eax
    jmp 2f
1:  mov $8, %eax
2:  add $128, %rsp
    outl %eax, $0xf4
    hlt
