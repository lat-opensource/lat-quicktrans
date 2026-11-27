/*
 * SPDX-FileCopyrightText: 2021-2026 LAT Project Authors
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

/* Pure algorithms from LATU tr-vpaes.c (623 lines).
 * Source SHA256: 0cfc64f6105d0c6481cc0c47098de987475f80dc337055d31d9a4ab421857561
 * Caller owns table loading, register allocation and state preservation.
 * Intended layout: tables f0..f7, scratch f8..f13, key f14, XMM f16..f31.
 */
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU) && \
    !defined(CONFIG_LATX_AVX_OPT)

static const uint8_t ft_vpaes_enc_tables[9][16] __attribute__((aligned(16))) = {
    {0x00,0x70,0x2a,0x5a,0x98,0xe8,0xb2,0xc2,0x08,0x78,0x22,0x52,0x90,0xe0,0xba,0xca},
    {0x00,0x4d,0x7c,0x31,0x7d,0x30,0x01,0x4c,0x81,0xcc,0xfd,0xb0,0xfc,0xb1,0x80,0xcd},
    {0x10,0x01,0x08,0x0d,0x0f,0x06,0x05,0x0e,0x02,0x0c,0x0b,0x0a,0x09,0x03,0x07,0x04},
    {0x10,0x07,0x0b,0x0f,0x06,0x0a,0x04,0x01,0x09,0x08,0x05,0x02,0x0c,0x0e,0x0d,0x03},
    {0x00,0xc7,0xbd,0x6f,0x17,0x6d,0xd2,0xd0,0x78,0xa8,0x02,0xc5,0x7a,0xbf,0xaa,0x15},
    {0x00,0x6a,0xbb,0x5f,0xa5,0x74,0xe4,0xcf,0xfa,0x35,0x2b,0x41,0xd1,0x90,0x1e,0x8e},
    {0x00,0x05,0x0a,0x0f,0x04,0x09,0x0e,0x03,0x08,0x0d,0x02,0x07,0x0c,0x01,0x06,0x0b},
    {0x00,0x02,0x04,0x06,0x08,0x0a,0x0c,0x0e,0x10,0x12,0x14,0x16,0x18,0x1a,0x1c,0x1e},
    {0x00,0x20,0x40,0x60,0x80,0xa0,0xc0,0xe0,0x1b,0x3b,0x5b,0x7b,0x9b,0xbb,0xdb,0xfb},
};

static const uint8_t ft_vpaes_dec_tables[9][16] __attribute__((aligned(16))) = {
    {0x00,0x5f,0x54,0x0b,0x04,0x5b,0x50,0x0f,0x1a,0x45,0x4e,0x11,0x1e,0x41,0x4a,0x15},
    {0x00,0x65,0x05,0x60,0xe6,0x83,0xe3,0x86,0x94,0xf1,0x91,0xf4,0x72,0x17,0x77,0x12},
    {0x10,0x01,0x08,0x0d,0x0f,0x06,0x05,0x0e,0x02,0x0c,0x0b,0x0a,0x09,0x03,0x07,0x04},
    {0x10,0x07,0x0b,0x0f,0x06,0x0a,0x04,0x01,0x09,0x08,0x05,0x02,0x0c,0x0e,0x0d,0x03},
    {0x00,0x40,0xf9,0x7e,0x53,0xea,0x87,0x13,0x2d,0x3e,0x94,0xd4,0xb9,0x6d,0xaa,0xc7},
    {0x00,0x1d,0x44,0x93,0x0f,0x56,0xd7,0x12,0x9c,0x8e,0xc5,0xd8,0x59,0x81,0x4b,0xca},
    {0x00,0x0d,0x0a,0x07,0x04,0x01,0x0e,0x0b,0x08,0x05,0x02,0x0f,0x0c,0x09,0x06,0x03},
    {0x00,0x02,0x04,0x06,0x08,0x0a,0x0c,0x0e,0x10,0x12,0x14,0x16,0x18,0x1a,0x1c,0x1e},
    {0x00,0x20,0x40,0x60,0x80,0xa0,0xc0,0xe0,0x1b,0x3b,0x5b,0x7b,0x9b,0xbb,0xdb,0xfb},
};

static const uint8_t ft_vpaes_keygen_tables[8][16] __attribute__((aligned(16))) = {
    {0x00,0x70,0x2a,0x5a,0x98,0xe8,0xb2,0xc2,0x08,0x78,0x22,0x52,0x90,0xe0,0xba,0xca},
    {0x00,0x4d,0x7c,0x31,0x7d,0x30,0x01,0x4c,0x81,0xcc,0xfd,0xb0,0xfc,0xb1,0x80,0xcd},
    {0x10,0x01,0x08,0x0d,0x0f,0x06,0x05,0x0e,0x02,0x0c,0x0b,0x0a,0x09,0x03,0x07,0x04},
    {0x10,0x07,0x0b,0x0f,0x06,0x0a,0x04,0x01,0x09,0x08,0x05,0x02,0x0c,0x0e,0x0d,0x03},
    {0x00,0xc7,0xbd,0x6f,0x17,0x6d,0xd2,0xd0,0x78,0xa8,0x02,0xc5,0x7a,0xbf,0xaa,0x15},
    {0x00,0x6a,0xbb,0x5f,0xa5,0x74,0xe4,0xcf,0xfa,0x35,0x2b,0x41,0xd1,0x90,0x1e,0x8e},
    {0x04,0x05,0x06,0x07,0x05,0x06,0x07,0x04,0x0c,0x0d,0x0e,0x0f,0x0d,0x0e,0x0f,0x0c},
    {0x00,0x00,0x00,0x00,0xff,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0x00,0x00,0x00},
};

#define FT_VPAES_DUP16(a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p) \
    a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p

static const uint8_t ft_vpaes_enc_tables_xv[9][32] __attribute__((aligned(32))) = {
    {FT_VPAES_DUP16(0x00,0x70,0x2a,0x5a,0x98,0xe8,0xb2,0xc2,0x08,0x78,0x22,0x52,0x90,0xe0,0xba,0xca)},
    {FT_VPAES_DUP16(0x00,0x4d,0x7c,0x31,0x7d,0x30,0x01,0x4c,0x81,0xcc,0xfd,0xb0,0xfc,0xb1,0x80,0xcd)},
    {FT_VPAES_DUP16(0x10,0x01,0x08,0x0d,0x0f,0x06,0x05,0x0e,0x02,0x0c,0x0b,0x0a,0x09,0x03,0x07,0x04)},
    {FT_VPAES_DUP16(0x10,0x07,0x0b,0x0f,0x06,0x0a,0x04,0x01,0x09,0x08,0x05,0x02,0x0c,0x0e,0x0d,0x03)},
    {FT_VPAES_DUP16(0x00,0xc7,0xbd,0x6f,0x17,0x6d,0xd2,0xd0,0x78,0xa8,0x02,0xc5,0x7a,0xbf,0xaa,0x15)},
    {FT_VPAES_DUP16(0x00,0x6a,0xbb,0x5f,0xa5,0x74,0xe4,0xcf,0xfa,0x35,0x2b,0x41,0xd1,0x90,0x1e,0x8e)},
    {FT_VPAES_DUP16(0x00,0x05,0x0a,0x0f,0x04,0x09,0x0e,0x03,0x08,0x0d,0x02,0x07,0x0c,0x01,0x06,0x0b)},
    {FT_VPAES_DUP16(0x00,0x02,0x04,0x06,0x08,0x0a,0x0c,0x0e,0x10,0x12,0x14,0x16,0x18,0x1a,0x1c,0x1e)},
    {FT_VPAES_DUP16(0x00,0x20,0x40,0x60,0x80,0xa0,0xc0,0xe0,0x1b,0x3b,0x5b,0x7b,0x9b,0xbb,0xdb,0xfb)},
};

static const uint8_t ft_vpaes_dec_tables_xv[9][32] __attribute__((aligned(32))) = {
    {FT_VPAES_DUP16(0x00,0x5f,0x54,0x0b,0x04,0x5b,0x50,0x0f,0x1a,0x45,0x4e,0x11,0x1e,0x41,0x4a,0x15)},
    {FT_VPAES_DUP16(0x00,0x65,0x05,0x60,0xe6,0x83,0xe3,0x86,0x94,0xf1,0x91,0xf4,0x72,0x17,0x77,0x12)},
    {FT_VPAES_DUP16(0x10,0x01,0x08,0x0d,0x0f,0x06,0x05,0x0e,0x02,0x0c,0x0b,0x0a,0x09,0x03,0x07,0x04)},
    {FT_VPAES_DUP16(0x10,0x07,0x0b,0x0f,0x06,0x0a,0x04,0x01,0x09,0x08,0x05,0x02,0x0c,0x0e,0x0d,0x03)},
    {FT_VPAES_DUP16(0x00,0x40,0xf9,0x7e,0x53,0xea,0x87,0x13,0x2d,0x3e,0x94,0xd4,0xb9,0x6d,0xaa,0xc7)},
    {FT_VPAES_DUP16(0x00,0x1d,0x44,0x93,0x0f,0x56,0xd7,0x12,0x9c,0x8e,0xc5,0xd8,0x59,0x81,0x4b,0xca)},
    {FT_VPAES_DUP16(0x00,0x0d,0x0a,0x07,0x04,0x01,0x0e,0x0b,0x08,0x05,0x02,0x0f,0x0c,0x09,0x06,0x03)},
    {FT_VPAES_DUP16(0x00,0x02,0x04,0x06,0x08,0x0a,0x0c,0x0e,0x10,0x12,0x14,0x16,0x18,0x1a,0x1c,0x1e)},
    {FT_VPAES_DUP16(0x00,0x20,0x40,0x60,0x80,0xa0,0xc0,0xe0,0x1b,0x3b,0x5b,0x7b,0x9b,0xbb,0xdb,0xfb)},
};

#undef FT_VPAES_DUP16

static void ft_vpaes_subbytes_lsx(uint32_t **out, int dst, int zero, int t0, int t1,
                                  int t2, int t3)
{
    FT_LA_VXOR_V_EMIT(out, zero, zero, zero);
    FT_LA_VANDI_B_EMIT(out, t0, dst, 0x0f);
    FT_LA_VSRLI_B_EMIT(out, t1, dst, 4);
    FT_LA_VSHUF_B_EMIT(out, t2, zero, 1, t1);
    FT_LA_VSHUF_B_EMIT(out, dst, zero, 0, t0);
    FT_LA_VXOR_V_EMIT(out, dst, dst, t2);
    FT_LA_VANDI_B_EMIT(out, t0, dst, 0x0f);
    FT_LA_VSHUF_B_EMIT(out, t2, zero, 3, t0);
    FT_LA_VSRLI_B_EMIT(out, t1, dst, 4);
    FT_LA_VSHUF_B_EMIT(out, dst, zero, 2, t1);
    FT_LA_VXOR_V_EMIT(out, t3, t1, t0);
    FT_LA_VXOR_V_EMIT(out, dst, dst, t2);
    FT_LA_VSHUF_B_EMIT(out, t0, zero, 2, t3);
    FT_LA_VSHUF_B_EMIT(out, dst, zero, 2, dst);
    FT_LA_VXOR_V_EMIT(out, t2, t0, t2);
    FT_LA_VXOR_V_EMIT(out, t0, dst, t3);
    FT_LA_VSHUF_B_EMIT(out, t2, zero, 2, t2);
    FT_LA_VSHUF_B_EMIT(out, t0, zero, 4, t0);
    FT_LA_VXOR_V_EMIT(out, t2, t2, t1);
    FT_LA_VSHUF_B_EMIT(out, t2, zero, 5, t2);
    FT_LA_VXOR_V_EMIT(out, dst, t0, t2);
    FT_LA_VXORI_B_EMIT(out, dst, dst, 99);
}

static inline __attribute__((always_inline)) int ft_vpaes_dec_table_lsx(
    uint32_t **out, int base, int table, int *loaded, int index)
{
    if (base < 0) {
        return index;
    }
    if (*loaded != index) {
        FT_LA_VLD_EMIT(out, table, base, index * 16);
        *loaded = index;
    }
    return table;
}

static inline __attribute__((always_inline)) void ft_vpaes_invsubbytes_lsx(
    uint32_t **out, int dst, int zero, int t0, int t1, int t2, int t3, int t4,
    int base, int table)
{
    uint32_t *code = *out;
    int loaded = -1;
    int lookup;

    FT_LA_VXOR_V_EMIT(&code, zero, zero, zero);
    FT_LA_VXORI_B_EMIT(&code, dst, dst, 99);
    FT_LA_VANDI_B_EMIT(&code, t0, dst, 0x0f);
    FT_LA_VSRLI_B_EMIT(&code, t1, dst, 4);
    lookup = ft_vpaes_dec_table_lsx(&code, base, table, &loaded, 1);
    FT_LA_VSHUF_B_EMIT(&code, t1, zero, lookup, t1);
    lookup = ft_vpaes_dec_table_lsx(&code, base, table, &loaded, 0);
    FT_LA_VSHUF_B_EMIT(&code, dst, zero, lookup, t0);
    FT_LA_VXOR_V_EMIT(&code, dst, dst, t1);
    FT_LA_VANDI_B_EMIT(&code, t0, dst, 0x0f);
    FT_LA_VSRLI_B_EMIT(&code, t1, dst, 4);
    lookup = ft_vpaes_dec_table_lsx(&code, base, table, &loaded, 2);
    FT_LA_VSHUF_B_EMIT(&code, t2, zero, lookup, t1);
    lookup = ft_vpaes_dec_table_lsx(&code, base, table, &loaded, 3);
    FT_LA_VSHUF_B_EMIT(&code, t3, zero, lookup, t0);
    FT_LA_VXOR_V_EMIT(&code, t0, t1, t0);
    FT_LA_VXOR_V_EMIT(&code, t2, t2, t3);
    lookup = ft_vpaes_dec_table_lsx(&code, base, table, &loaded, 2);
    FT_LA_VSHUF_B_EMIT(&code, t4, zero, lookup, t0);
    lookup = ft_vpaes_dec_table_lsx(&code, base, table, &loaded, 2);
    FT_LA_VSHUF_B_EMIT(&code, t2, zero, lookup, t2);
    FT_LA_VXOR_V_EMIT(&code, t3, t4, t3);
    FT_LA_VXOR_V_EMIT(&code, t0, t2, t0);
    lookup = ft_vpaes_dec_table_lsx(&code, base, table, &loaded, 2);
    FT_LA_VSHUF_B_EMIT(&code, t3, zero, lookup, t3);
    FT_LA_VXOR_V_EMIT(&code, t3, t3, t1);
    lookup = ft_vpaes_dec_table_lsx(&code, base, table, &loaded, 4);
    FT_LA_VSHUF_B_EMIT(&code, t0, zero, lookup, t0);
    lookup = ft_vpaes_dec_table_lsx(&code, base, table, &loaded, 5);
    FT_LA_VSHUF_B_EMIT(&code, t1, zero, lookup, t3);
    FT_LA_VXOR_V_EMIT(&code, dst, t0, t1);
    *out = code;
}

static inline __attribute__((always_inline)) void ft_vpaes_xtime_table_lsx(uint32_t **out, int dst, int src, int tmp,
                                     int tab_lo, int tab_hi)
{
    uint32_t *code = *out;

    FT_LA_VANDI_B_EMIT(&code, tmp, src, 0x0f);
    FT_LA_VSRLI_B_EMIT(&code, dst, src, 4);
    FT_LA_VSHUF_B_EMIT(&code, tmp, tab_lo, tab_lo, tmp);
    FT_LA_VSHUF_B_EMIT(&code, dst, tab_hi, tab_hi, dst);
    FT_LA_VXOR_V_EMIT(&code, dst, dst, tmp);
    *out = code;
}

static inline __attribute__((always_inline)) void ft_vpaes_mixcolumns_xtime_lsx(uint32_t **out, int dst, int tab_lo,
                                          int tab_hi, int t0, int t1, int t2, int t3)
{
    uint32_t *code = *out;

    ft_vpaes_xtime_table_lsx(&code, t0, dst, t3, tab_lo, tab_hi);
    FT_LA_VSHUF4I_B_EMIT(&code, t1, dst, 0x39);
    FT_LA_VSHUF4I_B_EMIT(&code, t2, dst, 0x4e);
    ft_vpaes_xtime_table_lsx(&code, dst, t1, t3, tab_lo, tab_hi);
    FT_LA_VSHUF4I_B_EMIT(&code, t3, t2, 0x39);
    FT_LA_VXOR_V_EMIT(&code, t2, t2, t3);
    FT_LA_VXOR_V_EMIT(&code, dst, dst, t1);
    FT_LA_VXOR_V_EMIT(&code, dst, dst, t0);
    FT_LA_VXOR_V_EMIT(&code, dst, dst, t2);
    *out = code;
}

static inline __attribute__((always_inline)) void ft_vpaes_invmixcolumns_xtime_lsx(uint32_t **out, int dst, int tab_lo,
                                             int tab_hi, int t0, int t1, int t2, int t3)
{
    uint32_t *code = *out;

    FT_LA_VSHUF4I_B_EMIT(&code, t0, dst, 0x4e);
    FT_LA_VXOR_V_EMIT(&code, t0, t0, dst);
    ft_vpaes_xtime_table_lsx(&code, t0, t0, t1, tab_lo, tab_hi);
    ft_vpaes_xtime_table_lsx(&code, t0, t0, t1, tab_lo, tab_hi);
    FT_LA_VXOR_V_EMIT(&code, dst, dst, t0);
    ft_vpaes_mixcolumns_xtime_lsx(&code, dst, tab_lo, tab_hi, t0, t1, t2, t3);
    *out = code;
}

static void ft_vpaes_subbytes_lasx(uint32_t **out, int dst, int zero, int t0, int t1,
                                   int t2, int t3)
{
    FT_LA_XVXOR_V_EMIT(out, zero, zero, zero);
    FT_LA_XVANDI_B_EMIT(out, t0, dst, 0x0f);
    FT_LA_XVSRLI_B_EMIT(out, t1, dst, 4);
    FT_LA_XVSHUF_B_EMIT(out, t2, zero, 1, t1);
    FT_LA_XVSHUF_B_EMIT(out, dst, zero, 0, t0);
    FT_LA_XVXOR_V_EMIT(out, dst, dst, t2);
    FT_LA_XVANDI_B_EMIT(out, t0, dst, 0x0f);
    FT_LA_XVSHUF_B_EMIT(out, t2, zero, 3, t0);
    FT_LA_XVSRLI_B_EMIT(out, t1, dst, 4);
    FT_LA_XVSHUF_B_EMIT(out, dst, zero, 2, t1);
    FT_LA_XVXOR_V_EMIT(out, t3, t1, t0);
    FT_LA_XVXOR_V_EMIT(out, dst, dst, t2);
    FT_LA_XVSHUF_B_EMIT(out, t0, zero, 2, t3);
    FT_LA_XVSHUF_B_EMIT(out, dst, zero, 2, dst);
    FT_LA_XVXOR_V_EMIT(out, t2, t0, t2);
    FT_LA_XVXOR_V_EMIT(out, t0, dst, t3);
    FT_LA_XVSHUF_B_EMIT(out, t2, zero, 2, t2);
    FT_LA_XVSHUF_B_EMIT(out, t0, zero, 4, t0);
    FT_LA_XVXOR_V_EMIT(out, t2, t2, t1);
    FT_LA_XVSHUF_B_EMIT(out, t2, zero, 5, t2);
    FT_LA_XVXOR_V_EMIT(out, dst, t0, t2);
    FT_LA_XVXORI_B_EMIT(out, dst, dst, 99);
}

static void ft_vpaes_invsubbytes_lasx(uint32_t **out, int dst, int zero, int t0, int t1,
                                      int t2, int t3, int t4)
{
    FT_LA_XVXOR_V_EMIT(out, zero, zero, zero);
    FT_LA_XVXORI_B_EMIT(out, dst, dst, 99);
    FT_LA_XVANDI_B_EMIT(out, t0, dst, 0x0f);
    FT_LA_XVSRLI_B_EMIT(out, t1, dst, 4);
    FT_LA_XVSHUF_B_EMIT(out, t1, zero, 1, t1);
    FT_LA_XVSHUF_B_EMIT(out, dst, zero, 0, t0);
    FT_LA_XVXOR_V_EMIT(out, dst, dst, t1);
    FT_LA_XVANDI_B_EMIT(out, t0, dst, 0x0f);
    FT_LA_XVSRLI_B_EMIT(out, t1, dst, 4);
    FT_LA_XVSHUF_B_EMIT(out, t2, zero, 2, t1);
    FT_LA_XVSHUF_B_EMIT(out, t3, zero, 3, t0);
    FT_LA_XVXOR_V_EMIT(out, t0, t1, t0);
    FT_LA_XVXOR_V_EMIT(out, t2, t2, t3);
    FT_LA_XVSHUF_B_EMIT(out, t4, zero, 2, t0);
    FT_LA_XVSHUF_B_EMIT(out, t2, zero, 2, t2);
    FT_LA_XVXOR_V_EMIT(out, t3, t4, t3);
    FT_LA_XVXOR_V_EMIT(out, t0, t2, t0);
    FT_LA_XVSHUF_B_EMIT(out, t3, zero, 2, t3);
    FT_LA_XVXOR_V_EMIT(out, t3, t3, t1);
    FT_LA_XVSHUF_B_EMIT(out, t0, zero, 4, t0);
    FT_LA_XVSHUF_B_EMIT(out, t1, zero, 5, t3);
    FT_LA_XVXOR_V_EMIT(out, dst, t0, t1);
}

static void ft_vpaes_xtime_table_lasx(uint32_t **out, int dst, int src, int tmp,
                                      int tab_lo, int tab_hi)
{
    FT_LA_XVANDI_B_EMIT(out, tmp, src, 0x0f);
    FT_LA_XVSRLI_B_EMIT(out, dst, src, 4);
    FT_LA_XVSHUF_B_EMIT(out, tmp, tab_lo, tab_lo, tmp);
    FT_LA_XVSHUF_B_EMIT(out, dst, tab_hi, tab_hi, dst);
    FT_LA_XVXOR_V_EMIT(out, dst, dst, tmp);
}

static void ft_vpaes_mixcolumns_xtime_lasx(uint32_t **out, int dst, int tab_lo,
                                           int tab_hi, int t0, int t1, int t2, int t3)
{
    ft_vpaes_xtime_table_lasx(out, t0, dst, t3, tab_lo, tab_hi);
    FT_LA_XVSHUF4I_B_EMIT(out, t1, dst, 0x39);
    FT_LA_XVSHUF4I_B_EMIT(out, t2, dst, 0x4e);
    ft_vpaes_xtime_table_lasx(out, dst, t1, t3, tab_lo, tab_hi);
    FT_LA_XVSHUF4I_B_EMIT(out, t3, t2, 0x39);
    FT_LA_XVXOR_V_EMIT(out, t2, t2, t3);
    FT_LA_XVXOR_V_EMIT(out, dst, dst, t1);
    FT_LA_XVXOR_V_EMIT(out, dst, dst, t0);
    FT_LA_XVXOR_V_EMIT(out, dst, dst, t2);
}

static void ft_vpaes_invmixcolumns_xtime_lasx(uint32_t **out, int dst, int tab_lo,
                                              int tab_hi, int t0, int t1, int t2,
                                              int t3)
{
    FT_LA_XVSHUF4I_B_EMIT(out, t0, dst, 0x4e);
    FT_LA_XVXOR_V_EMIT(out, t0, t0, dst);
    ft_vpaes_xtime_table_lasx(out, t0, t0, t1, tab_lo, tab_hi);
    ft_vpaes_xtime_table_lasx(out, t0, t0, t1, tab_lo, tab_hi);
    FT_LA_XVXOR_V_EMIT(out, dst, dst, t0);
    ft_vpaes_mixcolumns_xtime_lasx(out, dst, tab_lo, tab_hi, t0, t1, t2, t3);
}

static void ft_vpaes_keygenassist_lsx(uint32_t **out, int dst, int zero, int t0, int t1,
                                      int t2, int t3, int rcon, uint8_t imm)
{
    ft_vpaes_subbytes_lsx(out, dst, zero, t0, t1, t2, t3);
    FT_LA_VSHUF_B_EMIT(out, dst, zero, dst, 6);
    FT_LA_VLDI_EMIT(out, rcon, ((0 << 12) | imm));
    FT_LA_VAND_V_EMIT(out, rcon, rcon, 7);
    FT_LA_VXOR_V_EMIT(out, dst, dst, rcon);
}

#endif
