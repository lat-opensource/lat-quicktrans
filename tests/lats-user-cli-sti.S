/* SPDX-License-Identifier: MIT
 * Enter at cli_check or sti_check with CPL=3, IOPL=3 and the opposite IF.
 * Each entry must reach flags_ok. With IOPL below 3, expect #GP at entry.
 * The byte sequences use the code segment's native flags and stack width.
 */
.text
.globl cli_check, sti_check, flags_ok, flags_wrong
cli_check:
    cli
    .byte 0x9c, 0x58         /* PUSHF and POP into AX/EAX/RAX */
    test $2, %ah             /* IF is bit 9. */
    jz flags_ok
    jmp flags_wrong
sti_check:
    sti
    .byte 0x9c, 0x58
    test $2, %ah
    jnz flags_ok
flags_wrong:
    jmp flags_wrong
flags_ok:
    jmp flags_ok
