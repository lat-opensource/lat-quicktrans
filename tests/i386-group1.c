/*
 * SPDX-FileCopyrightText: 2026 LATX Project Authors
 *
 * SPDX-License-Identifier: MIT
 */

#include "quicktrans/detail/fast_decoder.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do {                                                 \
    if (!(expr)) {                                                       \
        fprintf(stderr, "check failed on line %d: %s\n", __LINE__, #expr); \
        exit(1);                                                         \
    }                                                                    \
} while (0)

typedef struct {
    unsigned size;
    unsigned opcode_offset;
    uint8_t bytes[8];
} Encoding;

static void check_i386(const Encoding *encoding)
{
    const uint8_t *bytes = encoding->bytes;
    FastDecodedFT direct;
    struct la_dt_insn insn;

    CHECK(fast_decoder_get_ft(bytes, encoding->size, 0, &direct, 0));
    CHECK(direct.fields.size == encoding->size);
    CHECK(direct.fields.alu_width == 8);
    CHECK(direct.fields.imm == 0x81);
    CHECK(fast_decoder_get(bytes, encoding->size, 0, &insn, 0));
    CHECK(insn.size == encoding->size);
    CHECK(insn.x86.opcode[0] == bytes[encoding->opcode_offset]);
    CHECK(!memcmp(insn.bytes, bytes, encoding->size));
    CHECK(insn.x86.operands[0].size == 1);
    CHECK(insn.x86.operands[1].imm == 0x81);

    for (unsigned n = 0; n < encoding->size; ++n) {
        CHECK(!fast_decoder_get_ft(bytes, n, 0, &direct, 0));
        CHECK(!fast_decoder_get(bytes, n, 0, &insn, 0));
    }
}

int main(void)
{
    static const Encoding forms[] = {
        { 3, 0, { 0x80, 0xc4, 0x81 } },
        { 4, 1, { 0x66, 0x80, 0xc7, 0x81 } },
        { 3, 0, { 0x80, 0x03, 0x81 } },
        { 4, 0, { 0x80, 0x43, 0x91, 0x81 } },
        { 7, 0, { 0x80, 0x83, 1, 2, 3, 4, 0x81 } },
        { 5, 0, { 0x80, 0x44, 0x73, 0x91, 0x81 } },
        { 8, 0, { 0x80, 0x04, 0x25, 1, 2, 3, 4, 0x81 } },
        { 7, 0, { 0x80, 0x05, 1, 2, 3, 4, 0x81 } },
        { 6, 1, { 0x67, 0x80, 0x06, 0x34, 0x12, 0x81 } },
        { 5, 1, { 0x67, 0x80, 0x46, 1, 0x81 } },
    };

    for (size_t i = 0; i < sizeof(forms) / sizeof(forms[0]); ++i) {
        for (unsigned ext = 0; ext < 8; ++ext) {
            Encoding test = forms[i];
            FastDecodedFT direct;
            FastDecodedTemplate canonical, alias;
            struct la_dt_insn insn;

            test.bytes[test.opcode_offset + 1] |= ext << 3;
            check_i386(&test);
            int found = fast_decoder_get_template(test.bytes, test.size, 0,
                                                  &canonical, 0);
            test.bytes[test.opcode_offset] = 0x82;
            check_i386(&test);
            CHECK(fast_decoder_get_template(test.bytes, test.size, 0,
                                            &alias, 0) == found);
            if (found) {
                CHECK(canonical.tmpl == alias.tmpl);
            }
            CHECK(!fast_decoder_get_ft(test.bytes, test.size, 0, &direct, 1));
            CHECK(!fast_decoder_get(test.bytes, test.size, 0, &insn, 1));
        }
    }
    return 0;
}
