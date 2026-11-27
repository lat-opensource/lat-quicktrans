/* SPDX-License-Identifier: MIT */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "fast_decoder.h"

static int failures;

static void check(int mode, const uint8_t *bytes, size_t size,
                  unsigned id, FastTemplateKind kind, bool terminal)
{
    FastDecodedFT ft;
    struct la_dt_insn full;

    if (!fast_decoder_get_ft(bytes, size, 0x1000, &ft, mode) ||
        !ft.fields_valid || ft.fields.size != size || ft.fields.id != id ||
        ft.fields.kind != kind || ft.is_tb_ending != terminal ||
        !fast_decoder_get(bytes, size, 0x1000, &full, mode) ||
        full.size != size || full.id != id) {
        fprintf(stderr, "%s-bit decode mismatch for", mode ? "64" : "32");
        for (size_t i = 0; i < size; i++) {
            fprintf(stderr, " %02x", bytes[i]);
        }
        fputc('\n', stderr);
        failures++;
        return;
    }
    if (kind == FT_NOP_MULTI || id == dt_X86_INS_UMONITOR) {
        FastDecodedTemplate decoded;
        if (!fast_decoder_get_template(bytes, size, 0x1000, &decoded, mode) ||
            !decoded.tmpl || decoded.tmpl->kind != kind) {
            fprintf(stderr, "wrong template from full decode (ID %u)\n", id);
            failures++;
        }
    }
}

static void check_nop_and_pabs(int mode)
{
    static const unsigned pabs[] = {
        dt_X86_INS_PABSB, dt_X86_INS_PABSW, dt_X86_INS_PABSD
    };

    for (unsigned i = 0; i < 3; i++) {
        uint8_t opcode = 0x1c + i;

        for (unsigned rm = 0; rm <= 1; rm++) {
            uint8_t modrm = rm ? 0xc0 : 0;
            uint8_t nop[] = {0x66, 0x0f, opcode, modrm};
            uint8_t rex_nop[] = {0x66, 0x48, 0x0f, opcode, modrm};
            uint8_t simd[] = {0x66, 0x0f, 0x38, opcode, modrm};

            check(mode, nop, sizeof(nop), dt_X86_INS_NOP, FT_NOP_MULTI, false);
            if (mode) {
                check(mode, rex_nop, sizeof(rex_nop), dt_X86_INS_NOP,
                      FT_NOP_MULTI, false);
            }
            check(mode, simd, sizeof(simd), pabs[i], FT_SIMD_BIN_XMM_XMMM,
                  false);
        }
    }

    /* A NOP with SIB and disp32 must consume the entire address encoding. */
    uint8_t sib[] = {0x66, 0x0f, 0x1e, 0x84, 0x78, 0x78, 0x56, 0x34, 0x12};
    check(mode, sib, sizeof(sib), dt_X86_INS_NOP, FT_NOP_MULTI, false);
    for (size_t n = 3; n < sizeof(sib); n++) {
        FastDecodedFT ft;
        struct la_dt_insn full;
        if (fast_decoder_get_ft(sib, n, 0x1000, &ft, mode) ||
            fast_decoder_get(sib, n, 0x1000, &full, mode)) {
            fprintf(stderr, "accepted truncated hint (%zu bytes)\n", n);
            failures++;
        }
    }
}

static void check_leave_width(int mode, const uint8_t *bytes, size_t size,
                              unsigned width)
{
    FastDecodedFT direct;
    FastDecodedTemplate full;
    FastTemplateFields fields;

    if (!fast_decoder_get_ft(bytes, size, 0x1000, &direct, mode) ||
        !direct.fields_valid || direct.fields.kind != FT_LEAVE ||
        direct.fields.alu_width != width ||
        !fast_decoder_get_template(bytes, size, 0x1000, &full, mode) ||
        !full.tmpl ||
        !fast_template_fill_fields_from_info(full.tmpl, &full.info, true,
                                             &fields) ||
        fields.kind != FT_LEAVE || fields.alu_width != width) {
        fprintf(stderr, "%s-bit LEAVE did not use a %u-bit frame\n",
                mode ? "64" : "32", width);
        failures++;
    }
}

static void check_push_rex(void)
{
    static const struct {
        uint8_t opcode[5];
        unsigned int length;
        FastTemplateKind wide;
        FastTemplateKind word;
    } forms[] = {
        {{0x50}, 1, FT_PUSH_R64, FT_PUSH_R16},
        {{0xff, 0xf0}, 2, FT_PUSH_RM64, FT_PUSH_RM16},
        {{0xff, 0x30}, 2, FT_PUSH_RM64, FT_PUSH_RM16},
        {{0x6a, 0xff}, 2, FT_PUSH_IMM8, FT_PUSH_IMM8},
        {{0x68, 0x34, 0x12, 0x90, 0x90}, 5, FT_PUSH_IMM32, FT_PUSH_IMM16},
        {{0x0f, 0xa0}, 2, FT_PUSH_SEG64, FT_PUSH_SEG16},
        {{0x0f, 0xa8}, 2, FT_PUSH_SEG64, FT_PUSH_SEG16},
    };
    for (size_t f = 0; f < sizeof(forms) / sizeof(forms[0]); f++) {
        for (int wide = 0; wide <= 1; wide++) {
            uint8_t bytes[8] = {0x67, wide ? 0x66 : 0x48, wide ? 0x48 : 0x66};
            FastTemplateKind expected = wide ? forms[f].wide : forms[f].word;
            size_t encoded = 3 + forms[f].length;
            unsigned width = wide ? 64 : 16;
            FastDecodedFT direct;
            FastDecodedTemplate full;
            FastTemplateFields fields;

            for (unsigned j = 0; j < forms[f].length; j++) {
                bytes[3 + j] = forms[f].opcode[j];
            }
            if (!wide && forms[f].opcode[0] == 0x68) {
                encoded -= 2;
            }
            if (!fast_decoder_get_ft(bytes, encoded, 0x1000, &direct, 1) ||
                !direct.fields_valid || direct.fields.size != encoded ||
                direct.fields.kind != expected ||
                (forms[f].opcode[0] != 0x0f && direct.fields.alu_width != width)) {
                fprintf(stderr, "wrong direct PUSH width or length for opcode %02x\n",
                        forms[f].opcode[0]);
                failures++;
            }
            /* The separate full decoder does not provide FS/GS stack templates. */
            if (forms[f].opcode[0] != 0x0f &&
                (!fast_decoder_get_template(bytes, encoded, 0x1000, &full, 1) ||
                 !full.tmpl || full.info.size != encoded ||
                 !fast_template_fill_fields_from_info(full.tmpl, &full.info,
                                                      true, &fields) ||
                 fields.kind != expected || fields.alu_width != width)) {
                fprintf(stderr, "wrong full PUSH width or length for opcode %02x\n",
                        forms[f].opcode[0]);
                failures++;
            }
            if ((forms[f].opcode[0] == 0x68 || forms[f].opcode[0] == 0x6a) &&
                (fast_decoder_get_ft(bytes, encoded - 1, 0x1000, &direct, 1) ||
                 fast_decoder_get_template(bytes, encoded - 1, 0x1000, &full, 1))) {
                fprintf(stderr, "accepted truncated PUSH immediate\n");
                failures++;
            }
        }
    }
}

int main(void)
{
    check_push_rex();
    static const struct {
        uint8_t bytes[4];
        size_t size;
        unsigned id;
        FastTemplateKind kind;
        bool terminal;
    } cases[] = {
        {{0x0f, 0x1c, 0x00},       3, dt_X86_INS_CLDEMOTE, FT_CLDEMOTE},
        {{0xf3, 0x0f, 0x1e, 0xfa}, 4, dt_X86_INS_NOP, FT_ENDBR64},
        {{0xf3, 0x0f, 0x1e, 0xfb}, 4, dt_X86_INS_NOP, FT_ENDBR32},
        {{0x0f, 0xae, 0xe8},       3, dt_X86_INS_LFENCE, FT_LFENCE},
        {{0x0f, 0xae, 0xf0},       3, dt_X86_INS_MFENCE, FT_MFENCE},
        {{0x0f, 0xae, 0xf8},       3, dt_X86_INS_SFENCE, FT_SFENCE},
        {{0xf3, 0x0f, 0xae, 0xf0}, 4, dt_X86_INS_UMONITOR, FT_HELPER_UD2, true},
    };

    for (int mode = 0; mode <= 1; mode++) {
        uint8_t umonitor[] = {0x67, 0xf3, 0x0f, 0xae, 0xf3};
        struct la_dt_insn full;
        check(mode, umonitor, sizeof(umonitor), dt_X86_INS_UMONITOR,
              FT_HELPER_UD2, true);
        if (!fast_decoder_get(umonitor, sizeof(umonitor), 0x1000, &full, mode) ||
            full.x86.operands[0].reg != (mode ? dt_X86_REG_EBX : dt_X86_REG_BX)) {
            fprintf(stderr, "wrong UMONITOR address register\n");
            failures++;
        }
        /* The other mandatory prefixes select UMWAIT and TPAUSE. */
        for (unsigned i = 0; i < 2; i++) {
            uint8_t wait[] = {i ? 0x66 : 0xf2, 0x0f, 0xae, 0xf0};
            FastDecodedFT ft;
            if ((fast_decoder_get_ft(wait, sizeof(wait), 0x1000, &ft, mode) &&
                 ft.fields.kind == FT_MFENCE) ||
                (fast_decoder_get(wait, sizeof(wait), 0x1000, &full, mode) &&
                 full.id == dt_X86_INS_MFENCE)) {
                fprintf(stderr, "prefixed wait instruction decoded as MFENCE\n");
                failures++;
            }
        }
        check_nop_and_pabs(mode);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            check(mode, cases[i].bytes, cases[i].size, cases[i].id,
                  cases[i].kind, cases[i].terminal);
        }
    }
    static const uint8_t plain[] = {0xc9};
    static const uint8_t rex_last[] = {0x66, 0x48, 0xc9};
    static const uint8_t opsize_last[] = {0x48, 0x66, 0xc9};
    static const uint8_t addr32_rex_last[] = {0x66, 0x67, 0x48, 0xc9};

    check_leave_width(0, plain, sizeof(plain), 32);
    check_leave_width(1, plain, sizeof(plain), 64);
    check_leave_width(1, rex_last, sizeof(rex_last), 64);
    check_leave_width(1, opsize_last, sizeof(opsize_last), 16);
    check_leave_width(1, addr32_rex_last, sizeof(addr32_rex_last), 64);
    return failures != 0;
}
