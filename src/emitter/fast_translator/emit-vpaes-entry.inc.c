/*
 * SPDX-FileCopyrightText: 2026 LATX Project Authors
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * LATU integration of the legacy vector AES sequences in emit-vpaes.inc.c.
 */
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU) && \
    !defined(CONFIG_LATX_AVX_OPT)
#include "emit-vpaes.inc.c"

static void ft_vpaes_load_tables(uint32_t **out, const void *table,
                                  int start, int count, bool lasx)
{
    ft_emit_li64(out, la_t0, (uintptr_t)table + start * (lasx ? 32 : 16));
    for (int i = 0; i < count; ++i) {
        if (lasx) {
            FT_LA_XVLD_EMIT(out, i, la_t0, i * 32);
        } else {
            FT_LA_VLD_EMIT(out, i, la_t0, i * 16);
        }
    }
}

static void ft_vpaes_round_lsx(uint32_t **out, int dst, int key,
                                      bool enc, bool last)
{
    const void *table = enc ? ft_vpaes_enc_tables :
                              ft_vpaes_dec_tables;

    /* f0..f7 hold tables, f8..f13 are scratch, f14 holds a copied key. */
    ft_vpaes_load_tables(out, table, 0, 7, false);
    if (enc) {
        ft_vpaes_subbytes_lsx(out, dst, 13, 8, 9, 10, 11);
        FT_LA_VSHUF_B_EMIT(out, dst, dst, dst, 6);
        if (!last) {
            ft_vpaes_load_tables(out, table, 7, 2, false);
            ft_vpaes_mixcolumns_xtime_lsx(out, dst, 0, 1, 8, 9, 10, 11);
        }
    } else {
        FT_LA_VSHUF_B_EMIT(out, dst, dst, dst, 6);
        ft_vpaes_invsubbytes_lsx(out, dst, 13, 8, 9, 10, 11, 12, -1, -1);
        if (!last) {
            ft_vpaes_load_tables(out, table, 7, 2, false);
            ft_vpaes_invmixcolumns_xtime_lsx(out, dst, 0, 1, 8, 9, 10, 11);
        }
    }
    FT_LA_VXOR_V_EMIT(out, dst, dst, key);
}

static void ft_vpaes_round_lasx(uint32_t **out, int dst, int key,
                                      bool enc, bool last)
{
    const void *table = enc ? ft_vpaes_enc_tables_xv :
                              ft_vpaes_dec_tables_xv;

    /* f0..f7 hold tables, f8..f13 are scratch, f14 holds a copied key. */
    ft_vpaes_load_tables(out, table, 0, 7, true);
    if (enc) {
        ft_vpaes_subbytes_lasx(out, dst, 13, 8, 9, 10, 11);
        FT_LA_XVSHUF_B_EMIT(out, dst, dst, dst, 6);
        if (!last) {
            ft_vpaes_load_tables(out, table, 7, 2, true);
            ft_vpaes_mixcolumns_xtime_lasx(out, dst, 0, 1, 8, 9, 10, 11);
        }
    } else {
        FT_LA_XVSHUF_B_EMIT(out, dst, dst, dst, 6);
        ft_vpaes_invsubbytes_lasx(out, dst, 13, 8, 9, 10, 11, 12);
        if (!last) {
            ft_vpaes_load_tables(out, table, 7, 2, true);
            ft_vpaes_invmixcolumns_xtime_lasx(out, dst, 0, 1, 8, 9, 10, 11);
        }
    }
    FT_LA_XVXOR_V_EMIT(out, dst, dst, key);
}

/* Use the same vector rounds with the tables loaded as needed. This keeps
 * the low host FP registers used for guest x87 and MMX untouched. */
static bool ft_emit_latu_aes_decrypt(uint32_t **out,
                                     const FastTemplateFields *fields,
                                     target_ulong pc, int dst, bool last)
{
    const int state = ft_xmm(dst);
    const int zero = ft_vscratch;
    const int t0 = ft_vscratch + 1, t1 = ft_vscratch + 2;
    const int t2 = ft_vscratch + 3, t3 = ft_vscratch + 4;
    const int t4 = ft_vscratch + 5, table = ft_vscratch + 6;
    const int saved_key = ft_vscratch + 7;
    const int base = la_t0;
    uint32_t *code = *out;
    int key;

    if (!ft_emit_xmmm_src(&code, fields, pc, &key)) {
        return false;
    }
    if (key == state || key == zero) {
        FT_LA_VOR_V_EMIT(&code, saved_key, key, key);
        key = saved_key;
    }
    ft_emit_li64(&code, base, (uintptr_t)ft_vpaes_dec_tables);
    FT_LA_VLD_EMIT(&code, table, base, 6 * 16);
    FT_LA_VSHUF_B_EMIT(&code, state, state, state, table);
    ft_vpaes_invsubbytes_lsx(&code, state, zero, t0, t1, t2, t3, t4, base, table);
    if (!last) {
        FT_LA_VLD_EMIT(&code, t4, base, 7 * 16);
        FT_LA_VLD_EMIT(&code, table, base, 8 * 16);
        ft_vpaes_invmixcolumns_xtime_lsx(&code, state, t4, table, t0, t1, t2, t3);
    }
    FT_LA_VXOR_V_EMIT(&code, state, state, key);
    *out = code;
    return true;
}

static bool ft_emit_latu_vpaes(uint32_t **out,
                                const FastTemplateFields *fields,
                                target_ulong pc, int dst_index)
{
    int dst = ft_xmm(dst_index);
    int src;
    int addr;
    bool round = fields->id != dt_X86_INS_AESIMC &&
                 fields->id != dt_X86_INS_AESKEYGENASSIST;
    bool lasx = round && option_enable_lasx;

    /* Complete the only guest-memory access before changing FP state. */
    if (fields->modrm_mod == 3) {
        int index = ft_modrm_rm_index(fields);
        if (index >= XMM_NUM) {
            return false;
        }
        src = ft_xmm(index);
    } else {
        if (!ft_emit_rip_or_mem_addr(out, fields, pc, &addr)) {
            return false;
        }
        src = 14;
        FT_LA_VLD_EMIT(out, src, addr, ft_mem_access_offset(fields, addr));
    }
    if (round && src == dst) {
        src = 14;
        if (lasx) {
            FT_LA_XVOR_V_EMIT(out, src, dst, dst);
        } else {
            FT_LA_VOR_V_EMIT(out, src, dst, dst);
        }
    } else if (!round && src != dst) {
        FT_LA_VOR_V_EMIT(out, dst, src, src);
    }

    /* Mode 0 saves TOP and disables LBT remapping; mode 1 keeps MMX
     * aliases; mode 2 has no live guest values in the low host FPRs. */
    ft_emit_save_fprs_to_env(out);
    if (round) {
        bool enc = fields->id == dt_X86_INS_AESENC ||
                   fields->id == dt_X86_INS_AESENCLAST;
        bool last = fields->id == dt_X86_INS_AESENCLAST ||
                    fields->id == dt_X86_INS_AESDECLAST;
        if (lasx) {
            ft_vpaes_round_lasx(out, dst, src, enc, last);
        } else {
            ft_vpaes_round_lsx(out, dst, src, enc, last);
        }
    } else if (fields->id == dt_X86_INS_AESIMC) {
        ft_vpaes_load_tables(out, ft_vpaes_dec_tables, 7, 2, false);
        ft_vpaes_invmixcolumns_xtime_lsx(out, dst, 0, 1, 8, 9, 10, 11);
    } else {
        ft_vpaes_load_tables(out, ft_vpaes_keygen_tables, 0, 8, false);
        ft_vpaes_keygenassist_lsx(out, dst, 8, 9, 10, 11, 12, 13,
                                 (uint8_t)fields->imm);
    }
    ft_emit_load_fprs_from_env(out);
    return true;
}
#endif
