#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check emitted branch operands and TU fallback without running guest code."""
import os
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
header = (root / 'include/quicktrans/detail/fast-template.h').read_text()
enum = header[header.index('typedef enum FastDirectBranchKind'):header.index(
    '} FastDirectBranchKind;') + len('} FastDirectBranchKind;')]
source = (root / 'src/emitter/fast_translator/emit-exit.inc.c').read_text()
branches = source[source.index('static bool ft_native_order'):source.index(
    'static int ft_emit_jcc_exit_or_self_loop')]
program = r"""
#include <assert.h>
#include <stdlib.h>
#include "quicktrans/detail/fast-la-emit.h"
#define CONFIG_LATX_TU 1
#define g_assert_not_reached abort
enum { la_zero = 0 };
typedef struct { void *s_data; } TranslationBlock;
typedef struct {
    int direct_cmp_lhs_gpr;
    FastDirectBranchKind direct_branch_kind;
    bool direct_float_xx;
} FastTemplateFields;
static bool ft_tu_direct_jcc_enabled(void) { return true; }
"""
checks = r"""
int main(void)
{
    TranslationBlock ordinary = {0}, tu = {&ordinary};
    const int a = 12, b = 17, offset = 4;
    FastTemplateFields f = { .direct_cmp_lhs_gpr = 1 };
    const uint32_t want[] = {
        FT_LA_BLT(a,b,offset),  FT_LA_BGE(a,b,offset),
        FT_LA_BLTU(a,b,offset), FT_LA_BGEU(a,b,offset),
        FT_LA_BGE(b,a,offset),  FT_LA_BLT(b,a,offset),
        FT_LA_BGEU(b,a,offset), FT_LA_BLTU(b,a,offset)
    };
    for (int k = FT_DIRECT_BRANCH_LT; k <= FT_DIRECT_BRANCH_GTU; ++k) {
        f.direct_branch_kind = k;
        assert(ft_jcc_branch(&ordinary,&f,a,b,false,offset) ==
               want[k - FT_DIRECT_BRANCH_LT]);
        assert(!ft_native_order(&tu,&f));
    }
    f.direct_cmp_lhs_gpr = -1;
    f.direct_float_xx = true;
    f.direct_branch_kind = FT_DIRECT_BRANCH_EQ;
    assert(ft_jcc_branch(&ordinary,&f,a,0,false,offset) == FT_LA_BCNEZ(0,offset));
    f.direct_branch_kind = FT_DIRECT_BRANCH_GEU;
    assert(ft_jcc_branch(&ordinary,&f,a,0,true,offset) == FT_LA_BCEQZ(2,offset));
    f.direct_float_xx = false;
    assert(ft_jcc_branch(&ordinary,&f,a,b,true,offset) == FT_LA_BEQ(a,b,offset));
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / 'check'
    subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Werror',
                    '-I', root / 'include', '-xc', '-', '-o', exe],
                   input=enum + '\n' + program + branches + checks, text=True, check=True)
    subprocess.run([exe], check=True)
