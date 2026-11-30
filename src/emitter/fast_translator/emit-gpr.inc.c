/*
 * SPDX-FileCopyrightText: 2026 LATX Project Authors
 *
 * SPDX-License-Identifier: MIT
 */

/* Keep architectural zero extension unless ordinary-TB analysis has proved
 * that this high half is overwritten before any observer. */
static void ft_emit_mov_imm32(uint32_t **out, int dst, uint32_t value,
                             bool omit_zext32)
{
#if !defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    omit_zext32 = false;
#endif
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
    if (value <= 0xfff) {
        FT_LA_ORI_EMIT(out, dst, la_zero, value);
        return;
    }
    FT_LA_LU12I_W_EMIT(out, dst, ft_simm20_field(value >> 12));
    if (value & 0xfff) {
        FT_LA_ORI_EMIT(out, dst, dst, value & 0xfff);
    }
    if ((value & 0x80000000u) && !omit_zext32) {
        FT_LA_BSTRPICK_D_EMIT(out, dst, dst, 31, 0);
    }
#else
    (void)omit_zext32;
    ft_emit_li32_two(out, dst, value);
    FT_LA_BSTRPICK_D_EMIT(out, dst, dst, 31, 0);
#endif
}

static int ft_emit_mov_reg_imm_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;

    (void)tb;
    (void)pc;

    switch (fields->kind) {
    case FT_MOV_R8_IMM8:
        if (fields->imm < 0 || fields->imm > 0xff) {
            return 0;
        }
        if (fields->rex < 0 && fields->reg >= 4 && fields->reg < 8) {
            int base = fields->reg & 3;

            FT_LA_ORI_EMIT(&out, la_t0, la_zero, fields->imm);
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(base), la_t0, 15, 8);
            return (out - code);
        }
        if (fields->reg < 0 || fields->reg >= GPR_NUM) {
            return 0;
        }
        FT_LA_ORI_EMIT(&out, la_t0, la_zero, fields->imm);
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(fields->reg), la_t0, 7, 0);
        break;
    case FT_MOV_R16_IMM16:
        if (fields->reg < 0 || fields->reg >= GPR_NUM ||
            fields->imm < 0 || fields->imm > 0xffff) {
            return 0;
        }
        if (fields->imm & 0xf000) {
            ft_emit_raw(&out, ft_gpr2_imm20(FT_LA_OPCODE_LU12I_W, la_t0,
                                            (uint32_t)fields->imm >> 12));
            FT_LA_ORI_EMIT(&out, la_t0, la_t0, fields->imm & 0xfff);
        } else {
            FT_LA_ORI_EMIT(&out, la_t0, la_zero, fields->imm & 0xfff);
        }
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(fields->reg), la_t0, 15, 0);
        break;
    case FT_MOV_R32_IMM32:
        if (fields->reg < 0 || fields->reg >= GPR_NUM) {
            return 0;
        }
        ft_emit_mov_imm32(&out, ft_gpr(fields->reg), (uint32_t)fields->imm,
                          ft_omit_gpr_zext32(fields));
        break;
    case FT_MOV_R64_IMM64:
        if (!ft_rex_w(fields) || fields->reg < 0 ||
            fields->reg >= GPR_NUM) {
            return 0;
        }
        ft_emit_li64(&out, ft_gpr(fields->reg), fields->imm64);
        break;
    default:
        return 0;
    }

    return (out - code);
}

static int ft_emit_mov_moffs_template(const FastTemplateFields *fields,
                                      TranslationBlock *tb, target_ulong pc,
                                      uint32_t *code)
{
    uint32_t *out = code;
    int addr = la_t0;
    int bytes = fields->alu_width / 8;
    bool aligned;

    (void)tb;

    if (bytes != 1 && bytes != 2 && bytes != 4 && bytes != 8) {
        return 0;
    }
    if (!ft_emit_guest_addr(&out, addr, fields->imm64)) {
        return 0;
    }
    aligned = fields->segment < 0 && (fields->imm64 & (bytes - 1)) == 0;
    if (fields->segment >= 0) {
        int seg_offset = offsetof(CPUX86State, segs[fields->segment].base);

        if (!ft_fits_simm12(seg_offset)) {
            return 0;
        }
        ft_emit_load_env(&out, la_t1, seg_offset, FT_LA_LD_TARGET);
        ft_emit_segment_sum(&out, addr, addr, la_t1);
    }

    if (fields->kind == FT_MOV_ACC_MOFFS) {
        if (!aligned && bytes > 1) {
            FT_LA_LD_BU_EMIT(&out, la_t1, addr, 0);
            for (int i = 1; i < bytes; ++i) {
                FT_LA_LD_BU_EMIT(&out, la_t2, addr, i);
                FT_LA_SLLI_D_EMIT(&out, la_t2, la_t2, i * 8);
                FT_LA_OR_EMIT(&out, la_t1, la_t1, la_t2);
            }
            if (bytes < 4) {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(rax_index), la_t1,
                                     fields->alu_width - 1, 0);
            } else {
                FT_LA_OR_EMIT(&out, ft_gpr(rax_index), la_t1, la_zero);
            }
            return out - code;
        }
        switch (fields->alu_width) {
        case 8:
            FT_LA_LD_BU_EMIT(&out, la_t1, addr, 0);
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(rax_index), la_t1, 7, 0);
            break;
        case 16:
            FT_LA_LD_HU_EMIT(&out, la_t1, addr, 0);
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(rax_index), la_t1, 15, 0);
            break;
        case 32:
            FT_LA_LD_WU_EMIT(&out, ft_gpr(rax_index), addr, 0);
            break;
        case 64:
            FT_LA_LD_D_EMIT(&out, ft_gpr(rax_index), addr, 0);
            break;
        default:
            return 0;
        }
    } else if (fields->kind == FT_MOV_MOFFS_ACC) {
        if (ft_emit_data_store(&out, pc, addr, 0, ft_gpr(rax_index), bytes)) {
            return out - code;
        }
        if (!aligned && bytes > 1) {
            FT_LA_ST_B_EMIT(&out, ft_gpr(rax_index), addr, 0);
            for (int i = 1; i < bytes; ++i) {
                FT_LA_SRLI_D_EMIT(&out, la_t1, ft_gpr(rax_index), i * 8);
                FT_LA_ST_B_EMIT(&out, la_t1, addr, i);
            }
            return out - code;
        }
        switch (fields->alu_width) {
        case 8:
            FT_LA_ST_B_EMIT(&out, ft_gpr(rax_index), addr, 0);
            break;
        case 16:
            FT_LA_ST_H_EMIT(&out, ft_gpr(rax_index), addr, 0);
            break;
        case 32:
            FT_LA_ST_W_EMIT(&out, ft_gpr(rax_index), addr, 0);
            break;
        case 64:
            FT_LA_ST_D_EMIT(&out, ft_gpr(rax_index), addr, 0);
            break;
        default:
            return 0;
        }
    } else {
        return 0;
    }

    return out - code;
}

static int ft_emit_bswap_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;

    (void)tb;
    (void)pc;

    if (fields->reg < 0 || fields->reg >= GPR_NUM) {
        return 0;
    }
    if (fields->kind == FT_BSWAP_R32) {
        if (ft_rex_w(fields)) {
            return 0;
        }
        FT_LA_REVB_2W_EMIT(&out, ft_gpr(fields->reg), ft_gpr(fields->reg));
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(fields->reg),
                              ft_gpr(fields->reg), 31, 0);
    } else {
        if (!ft_rex_w(fields)) {
            return 0;
        }
        FT_LA_REVB_D_EMIT(&out, ft_gpr(fields->reg), ft_gpr(fields->reg));
    }
    return (out - code);
}

static int ft_emit_rdrand_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int dst = fields->reg;

    (void)tb;

    if (dst < 0 || dst >= GPR_NUM) {
        return 0;
    }

    FT_LA_RDTIME_D_EMIT(&out, la_t2, la_t3);
    ft_emit_li64(&out, la_t3, pc);
    FT_LA_XOR_EMIT(&out, la_t2, la_t2, la_t3);

    switch (fields->kind) {
    case FT_RDRAND_R64:
        if (!ft_rex_w(fields)) {
            return 0;
        }
        FT_LA_OR_EMIT(&out, ft_gpr(dst), la_t2, la_zero);
        break;
    case FT_RDRAND_R32:
        if (ft_rex_w(fields)) {
            return 0;
        }
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), la_t2, 31, 0);
        break;
    case FT_RDRAND_R16:
        if (ft_rex_w(fields)) {
            return 0;
        }
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_t2, 15, 0);
        break;
    default:
        return 0;
    }

    if (!fields->skip_flags) {
        FT_LA_X86MTFLAG_EMIT(&out, la_zero,
                             CF_USEDEF_BIT | PF_USEDEF_BIT |
                             AF_USEDEF_BIT | ZF_USEDEF_BIT |
                             SF_USEDEF_BIT | OF_USEDEF_BIT);
        FT_LA_ORI_EMIT(&out, la_t4, la_zero, 0xfff);
        FT_LA_X86MTFLAG_EMIT(&out, la_t4, CF_USEDEF_BIT);
    }
    return (out - code);
}

#ifdef QUICKTRANS_LATU
static void ft_emit_latu_store_seg(uint32_t **out, int seg);
#endif

static int ft_emit_mov_segment_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int seg = fields->reg;
    int selector_offset;

    (void)tb;

    if (seg < es_index || seg > gs_index) {
        return 0;
    }
    if (fields->kind == FT_MOV_SEG_RM && seg == cs_index) {
        return 0;
    }

    selector_offset = offsetof(CPUX86State, segs[seg].selector);

    if (fields->kind == FT_MOV_RM_SEG) {
#ifdef QUICKTRANS_LATU
        if (fields->modrm_mod == 3 &&
            (ft_rex_w(fields) ||
             fields->prefix2 != dt_X86_PREFIX_OPSIZE)) {
            int dst = ft_modrm_rm_index(fields);

            if (dst < 0 || dst >= GPR_NUM) {
                return 0;
            }
            /* LD_WU already zero-extends the selector for 32/64-bit writes. */
            ft_emit_load_env(&out, ft_gpr(dst), selector_offset,
                             FT_LA_OPCODE_LD_WU);
            return out - code;
        }
#endif
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (fields->modrm_mod != 3 && !ft_rip_relative_mem(fields)) {
            /* Load into the same register the general store would use
             * after preserving its source for address calculation. */
            int selector = ft_store_address_needs_no_scratch(fields) ?
                la_t0 : la_t3;

            ft_emit_load_env(&out, selector, selector_offset, FT_LA_OPCODE_LD_WU);
#if defined(TARGET_X86_64) && !defined(QUICKTRANS_LATU_I386)
            if (fields->modrm_mod == 2 && !fields->addr32 &&
                fields->segment < 0 && tb && (tb->flags & HF_CS64_MASK) &&
                !ft_fits_simm12(fields->disp)) {
                int offset = ft_simm12_field((uint32_t)fields->disp);
                int64_t high = (int64_t)fields->disp - offset;
                int base;

                /* LU12I.W sign-extends. Keep the general path when rounding
                 * a positive displacement would carry into bit 31. */
                if (high <= INT32_MAX && ft_base_from_modrm_sib(fields, &base)) {
                    int addr = ft_addr_scratch0();

                    FT_LA_LU12I_W_EMIT(&out, addr,
                                      ft_simm20_field((uint32_t)high >> 12));
                    FT_LA_ADD_D_EMIT(&out, addr, ft_gpr(base), addr);
                    FT_LA_ST_H_EMIT(&out, selector, addr, offset);
                    return out - code;
                }
            }
            /* In long mode, ST.H can apply the SIB displacement itself. */
            if (fields->modrm_mod == 1 && fields->modrm_rm == 4 &&
                fields->disp && !fields->addr32 && fields->segment < 0 &&
                tb && (tb->flags & HF_CS64_MASK) && ft_sib_has_index(fields)) {
                int index = ft_sib_index_index(fields);
                int scale = ft_sib_scale(fields);
                int addr = ft_addr_scratch0();
                int base;

                if (index >= GPR_NUM ||
                    !ft_base_from_modrm_sib_with_index(fields, &base)) {
                    return 0;
                }
                if (scale) {
                    FT_LA_ALSL_D_EMIT(&out, addr, ft_gpr(index),
                                     ft_gpr(base), scale - 1);
                } else {
                    FT_LA_ADD_D_EMIT(&out, addr, ft_gpr(base), ft_gpr(index));
                }
                FT_LA_ST_H_EMIT(&out, selector, addr, fields->disp);
                return out - code;
            }
#endif
            if (!ft_emit_store_rm16_prepared(&out, fields, pc, selector)) {
                return 0;
            }
            return out - code;
        }
#endif
        ft_emit_load_env(&out, la_t0, selector_offset, FT_LA_OPCODE_LD_WU);

        if (fields->modrm_mod == 3) {
            int dst = ft_modrm_rm_index(fields);

            if (dst < 0 || dst >= GPR_NUM) {
                return 0;
            }
            if (fields->prefix2 == dt_X86_PREFIX_OPSIZE) {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_t0, 15, 0);
            } else if (ft_rex_w(fields)) {
                FT_LA_OR_EMIT(&out, ft_gpr(dst), la_t0, la_zero);
            } else {
                FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), la_t0, 31, 0);
            }
            return (out - code);
        }

        if (!ft_emit_store_rm16(&out, fields, pc, la_t0)) {
            return 0;
        }
        return (out - code);
    }

    if (fields->kind == FT_MOV_SEG_RM) {
#ifdef QUICKTRANS_LATU
        int src;

        if (!ft_emit_load_rm16(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_BSTRPICK_D_EMIT(&out, la_t2, src, 15, 0);
        ft_emit_latu_store_seg(&out, seg);
        return (out - code);
#elif defined(CONFIG_SOFTMMU)
        int src;
        if (!tb || !(tb->flags & HF_PE_MASK) || (tb->flags & HF_VM_MASK) ||
            !ft_emit_load_rm16(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_BSTRPICK_D_EMIT(&out, la_t0, src, 15, 0);
        ft_emit_store_env(&out, la_t0, offsetof(CPUX86State, tmparea[0]),
                          FT_LA_OPCODE_ST_D);
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv), FT_LA_OPCODE_ST_D);
        bool static_context = ft_emit_nofp_helper_prologue(&out);
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_li32(&out, la_a1, seg);
        ft_emit_load_env(&out, la_a2, offsetof(CPUX86State, tmparea[0]),
                         FT_LA_OPCODE_LD_D);
        ft_emit_default_helper_call(&out, (void *)helper_load_seg, 1u << 0, static_context);
        ft_emit_nofp_helper_epilogue(&out, static_context);
        if (ft_lats_system_mov_continues(tb, fields)) {
            return out - code;
        }
        if (seg == R_SS && inhibit_irq_hflags() && !(tb->flags & HF_INHIBIT_IRQ_MASK)) {
            ft_emit_load_env(&out, la_t0, ft_lsenv_offset_of_hflags(lsenv),
                             FT_LA_OPCODE_LD_WU);
            FT_LA_ORI_EMIT(&out, la_t0, la_t0, HF_INHIBIT_IRQ_MASK);
            ft_emit_store_env(&out, la_t0, ft_lsenv_offset_of_hflags(lsenv),
                              FT_LA_OPCODE_ST_W);
        }
        ft_emit_li64(&out, la_t0, pc + fields->size);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_t0, la_t1);
        return out - code;
#else
        return 0;
#endif
    }

    return 0;
}

static int ft_movbe_width(FastTemplateKind kind)
{
    switch (kind) {
    case FT_MOVBE_R64_M64:
    case FT_MOVBE_M64_R64:
        return 64;
    case FT_MOVBE_R16_M16:
    case FT_MOVBE_M16_R16:
        return 16;
    case FT_MOVBE_R32_M32:
    case FT_MOVBE_M32_R32:
        return 32;
    default:
        return 0;
    }
}

static bool ft_movbe_is_store(FastTemplateKind kind)
{
    return kind == FT_MOVBE_M64_R64 ||
           kind == FT_MOVBE_M32_R32 ||
           kind == FT_MOVBE_M16_R16;
}

static void ft_emit_movbe_reverse(uint32_t **out, int dst, int src, int width)
{
    if (width == 64) {
        FT_LA_REVB_D_EMIT(out, dst, src);
    } else if (width == 32) {
        FT_LA_REVB_2W_EMIT(out, dst, src);
        FT_LA_BSTRPICK_D_EMIT(out, dst, dst, 31, 0);
    } else {
        FT_LA_REVB_2H_EMIT(out, dst, src);
#if !defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
        FT_LA_BSTRPICK_D_EMIT(out, dst, dst, 15, 0);
#endif
        /* LATU consumers store/insert only the reversed low halfword. */
    }
}

static int ft_emit_movbe_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int width = ft_movbe_width(fields->kind);
    int reg = ft_modrm_reg_index(fields);
    bool is_store = ft_movbe_is_store(fields->kind);
    int value;

    (void)tb;

    if (!width || reg >= GPR_NUM || fields->modrm_mod == 3) {
        return 0;
    }
    if ((width == 64) != ft_rex_w(fields)) {
        return 0;
    }
    if (width == 16 && fields->prefix2 != dt_X86_PREFIX_OPSIZE) {
        return 0;
    }
    if (width == 32 && fields->prefix2 == dt_X86_PREFIX_OPSIZE) {
        return 0;
    }

    if (is_store) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (width == 32) {
            /* ST.W consumes only the reversed low word. */
            FT_LA_REVB_2W_EMIT(&out, la_t2, ft_gpr(reg));
        } else
#endif
        ft_emit_movbe_reverse(&out, la_t2, ft_gpr(reg), width);
        if (width == 64) {
            if (!ft_emit_store_rm64(&out, fields, pc, la_t2)) {
                return 0;
            }
        } else if (width == 32) {
            if (!ft_emit_store_rm32(&out, fields, pc, la_t2, false)) {
                return 0;
            }
        } else if (!ft_emit_store_rm16(&out, fields, pc, la_t2)) {
            return 0;
        }
        return (out - code);
    }

    if (width == 64) {
        if (!ft_emit_load_rm64(&out, fields, pc, &value)) {
            return 0;
        }
    } else if (width == 32) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (!ft_emit_load_rm32_zext(&out, fields, pc, la_t0)) {
            return 0;
        }
        /* REVB.2W reverses each word independently, preserving the zero high word. */
        FT_LA_REVB_2W_EMIT(&out, ft_gpr(reg), la_t0);
        return out - code;
#else
        if (!ft_emit_load_rm32(&out, fields, pc, &value)) {
            return 0;
        }
#endif
    } else if (!ft_emit_load_rm16(&out, fields, pc, &value)) {
        return 0;
    }
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
    if (width == 32 || width == 64) {
        /* Reverse already writes the complete zero-extended r32 result. */
        ft_emit_movbe_reverse(&out, ft_gpr(reg), value, width);
        return out - code;
    }
#endif
    ft_emit_movbe_reverse(&out, la_t2, value, width);
    if (width == 64) {
        FT_LA_OR_EMIT(&out, ft_gpr(reg), la_t2, la_zero);
    } else if (width == 32) {
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(reg), la_t2, 31, 0);
    } else {
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(reg), la_t2, 15, 0);
    }
    return (out - code);
}

static int ft_crc32_source_width(FastTemplateKind kind)
{
    switch (kind) {
    case FT_CRC32_R_RM8:
        return 8;
    case FT_CRC32_R_RM16:
        return 16;
    case FT_CRC32_R_RM32:
        return 32;
    case FT_CRC32_R_RM64:
        return 64;
    default:
        return 0;
    }
}

static int ft_emit_crc32_template(const FastTemplateFields *fields,
                                  TranslationBlock *tb, target_ulong pc,
                                  uint32_t *code)
{
    uint32_t *out = code;
    int width = ft_crc32_source_width(fields->kind);
    int dst = ft_modrm_reg_index(fields);
    int src;

    (void)tb;

    if (!width || dst >= GPR_NUM ||
        fields->prefix0 != dt_X86_PREFIX_REPNE) {
        return 0;
    }
    if ((width == 16 &&
         (ft_rex_w(fields) || fields->prefix2 != dt_X86_PREFIX_OPSIZE)) ||
        (width == 32 &&
         (ft_rex_w(fields) || fields->prefix2 == dt_X86_PREFIX_OPSIZE)) ||
        (width == 64 && !ft_rex_w(fields)) ||
        (width == 8 && fields->prefix2 == dt_X86_PREFIX_OPSIZE)) {
        return 0;
    }

#if defined(QUICKTRANS_LATU_I386) && !defined(CONFIG_SOFTMMU)
    /* When the source is the accumulator's own low byte, the first
     * CRC-32C table index is zero. Only the unsigned shift remains. */
    if (width == 8 && fields->modrm_mod == 3 &&
        dst < 4 && fields->modrm_rm == dst) {
        FT_LA_SRLI_W_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 8);
        return out - code;
    }
#elif defined(TARGET_X86_64) && !defined(CONFIG_SOFTMMU)
    if (width == 8 && fields->modrm_mod == 3 &&
        !ft_modrm_rm_is_high8(fields) && ft_modrm_rm_index(fields) == dst) {
        FT_LA_SRLI_W_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 8);
        return out - code;
    }
#endif
    switch (width) {
    case 8:
        if (!ft_emit_load_rm8(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_CRCC_W_B_W_EMIT(&out, ft_gpr(dst), src, ft_gpr(dst));
        break;
    case 16:
        if (!ft_emit_load_rm16(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_CRCC_W_H_W_EMIT(&out, ft_gpr(dst), src, ft_gpr(dst));
        break;
    case 32:
        if (!ft_emit_load_rm32(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_CRCC_W_W_W_EMIT(&out, ft_gpr(dst), src, ft_gpr(dst));
        break;
    case 64:
        if (!ft_emit_load_rm64(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_CRCC_W_D_W_EMIT(&out, ft_gpr(dst), src, ft_gpr(dst));
        break;
    default:
        return 0;
    }
    FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
    return out - code;
}

static int ft_emit_adx_template(const FastTemplateFields *fields,
                                TranslationBlock *tb, target_ulong pc,
                                uint32_t *code)
{
    uint32_t *out = code;
    int width;
    int dst = ft_modrm_reg_index(fields);
    int src;
    bool is_adox;
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    const int saved_flags = la_t2;
#else
    const int saved_flags = la_t0;
#endif

    (void)tb;

    switch (fields->kind) {
    case FT_ADCX_R32_RM32:
        width = 32;
        is_adox = false;
        break;
    case FT_ADCX_R64_RM64:
        width = 64;
        is_adox = false;
        break;
    case FT_ADOX_R32_RM32:
        width = 32;
        is_adox = true;
        break;
    case FT_ADOX_R64_RM64:
        width = 64;
        is_adox = true;
        break;
    default:
        return 0;
    }

    if (dst >= GPR_NUM || (width == 64) != ft_rex_w(fields) ||
        (is_adox && (fields->id != dt_X86_INS_ADOX ||
                     fields->prefix0 != dt_X86_PREFIX_REP ||
                     fields->prefix2 != 0)) ||
        (!is_adox && (fields->id != dt_X86_INS_ADCX ||
                      fields->prefix0 != 0 ||
                      fields->prefix2 != dt_X86_PREFIX_OPSIZE))) {
        return 0;
    }
    if (width == 64) {
        if (!ft_emit_load_rm64(&out, fields, pc, &src)) {
            return 0;
        }
    } else if (!ft_emit_load_rm32(&out, fields, pc, &src)) {
        return 0;
    }

#if !defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
    /* A memory source may live in t0, which holds saved flags below. */
    if (src == la_t0) {
        FT_LA_OR_EMIT(&out, la_t2, src, la_zero);
        src = la_t2;
    }
#endif
    /* Keep the loaded operand in t0 and save flags in the unused t2. */
    FT_LA_X86MFFLAG_EMIT(&out, saved_flags, 0x3f);
    FT_LA_BSTRPICK_D_EMIT(&out, la_t1, saved_flags,
                          is_adox ? 11 : 0, is_adox ? 11 : 0);
    if (is_adox) {
        FT_LA_X86MTFLAG_EMIT(&out, la_t1, CF_USEDEF_BIT);
    }
    if (width == 64) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        /* Consume both original inputs for flags before overwriting dst. */
        FT_LA_X86ADC_D_EMIT(&out, ft_gpr(dst), src);
        FT_LA_ADD_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), src);
        FT_LA_ADD_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), la_t1);
#else
        FT_LA_ADD_D_EMIT(&out, la_t3, ft_gpr(dst), src);
        FT_LA_ADD_D_EMIT(&out, la_t3, la_t3, la_t1);
        FT_LA_X86ADC_D_EMIT(&out, ft_gpr(dst), src);
        FT_LA_OR_EMIT(&out, ft_gpr(dst), la_t3, la_zero);
#endif
    } else {
        FT_LA_ADD_W_EMIT(&out, la_t3, ft_gpr(dst), src);
        FT_LA_ADD_W_EMIT(&out, la_t3, la_t3, la_t1);
        FT_LA_X86ADC_W_EMIT(&out, ft_gpr(dst), src);
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), la_t3, 31, 0);
    }

    if (is_adox) {
        FT_LA_X86MFFLAG_EMIT(&out, la_t1, CF_USEDEF_BIT);
        FT_LA_BSTRINS_D_EMIT(&out, saved_flags, la_t1, 11, 11);
        FT_LA_X86MTFLAG_EMIT(&out, saved_flags, 0x3f);
    } else {
        FT_LA_X86MTFLAG_EMIT(&out, saved_flags,
                             PF_USEDEF_BIT | AF_USEDEF_BIT | ZF_USEDEF_BIT |
                             SF_USEDEF_BIT | OF_USEDEF_BIT);
    }
    return out - code;
}

static int ft_emit_rdtsc_template(const FastTemplateFields *fields,
                                  TranslationBlock *tb, target_ulong pc,
                                  uint32_t *code)
{
    uint32_t *out = code;

    (void)tb;

#ifdef CONFIG_SOFTMMU
    if (fields->kind != FT_RDTSC && fields->kind != FT_RDTSCP) {
        return 0;
    }

#if !defined(QUICKTRANS_LATU) && !defined(CONFIG_LATX_RR)
    if (option_opt_rdtsc_rdtscp) {
        /* Match the old LATS CONFIG_TSC_X25 scaling. */
        FT_LA_RDTIME_D_EMIT(&out, la_t2, la_t3);
        FT_LA_SLLI_D_EMIT(&out, la_t3, la_t2, 4);
        FT_LA_ADD_D_EMIT(&out, la_t3, la_t3, la_t2);
        FT_LA_SLLI_D_EMIT(&out, la_t2, la_t2, 3);
        FT_LA_ADD_D_EMIT(&out, la_t2, la_t2, la_t3);
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(edx_index), la_t2, 63, 32);
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(eax_index), la_t2, 31, 0);
    } else
#endif
    {
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        if (!ft_emit_lats_nofp_helper(&out, (void *)helper_rdtsc)) {
            ft_emit_helper_prologue(&out);
            ft_emit_cpu_env_ptr(&out, la_a0);
            ft_emit_host_call(&out, (void *)helper_rdtsc, 1u << 0);
            ft_emit_helper_epilogue(&out);
        }
    }
    if (fields->kind == FT_RDTSCP) {
        ft_emit_load_env(&out, ft_gpr(ecx_index),
                         offsetof(CPUX86State, tsc_aux),
                         FT_LA_OPCODE_LD_WU);
    }
#else
    (void)pc;

    switch (fields->kind) {
    case FT_RDTSC:
        FT_LA_RDTIME_D_EMIT(&out, la_t2, la_zero);
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(edx_index), la_t2, 63, 32);
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(eax_index), la_t2, 31, 0);
        break;
    case FT_RDTSCP:
        FT_LA_RDTIME_D_EMIT(&out, la_t2, la_t3);
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(edx_index), la_t2, 63, 32);
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(eax_index), la_t2, 31, 0);
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(ecx_index), la_t3, 31, 0);
        break;
    default:
        return 0;
    }
#endif

    return (out - code);
}

static int ft_emit_movnti_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int src = ft_modrm_reg_index(fields);

    (void)tb;

    if (src >= GPR_NUM || fields->modrm_mod == 3) {
        return 0;
    }

    if (ft_rex_w(fields)) {
        if (!ft_emit_store_rm64(&out, fields, pc, ft_gpr(src))) {
            return 0;
        }
    } else {
        if (!ft_emit_store_rm32(&out, fields, pc, ft_gpr(src), false)) {
            return 0;
        }
    }

    return (out - code);
}

static int ft_emit_movsxd_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int dst;
    int src;
    int width;

    switch (fields->kind) {
    case FT_MOVSXD_R64_RM32:
        width = 64;
        break;
    case FT_MOVSXD_R32_RM32:
        width = 32;
        break;
    case FT_MOVSXD_R16_RM16:
        width = 16;
        break;
    default:
        return 0;
    }

    if ((width == 64) != ft_rex_w(fields) ||
        (!ft_rex_w(fields) &&
         (width == 16) !=
             (fields->prefix2 == dt_X86_PREFIX_OPSIZE))) {
        return 0;
    }
    dst = ft_modrm_reg_index(fields);
    if (dst >= GPR_NUM) {
        return 0;
    }
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
    if (width == 64 && fields->modrm_mod != 3) {
        int addr;

        if (ft_rip_relative_mem(fields)) {
            target_ulong target = pc + fields->size + fields->disp;

#if defined(FT_HAS_USER_RIP_LOAD) && defined(HWCAP_LOONGARCH_UAL) && !defined(QUICKTRANS_LATU_I386)
            /* A single in-page hardware load leaves the destination untouched
             * on a fault. Preserve byte-wise handling at page boundaries. */
            if ((target & 3) != 0 && tb && (tb->flags & HF_CS64_MASK) &&
                (target & ~TARGET_PAGE_MASK) <= TARGET_PAGE_SIZE - sizeof(uint32_t) &&
                (qemu_getauxval(AT_HWCAP) & HWCAP_LOONGARCH_UAL)) {
                int offset = ft_simm12_field(target);
                if (!ft_emit_guest_addr(&out, la_t1, target - offset)) {
                    return 0;
                }
                FT_LA_LD_W_EMIT(&out, ft_gpr(dst), la_t1, offset);
                return out - code;
            }
#endif
            if ((target & 3) == 0) {
                if (!ft_emit_guest_addr(&out, la_t1, target)) {
                    return 0;
                }
                FT_LA_LD_W_EMIT(&out, ft_gpr(dst), la_t1, 0);
                return out - code;
            }
        } else {
            if (!ft_emit_mem_addr(&out, fields, &addr)) {
                return 0;
            }
            /* LD.W already sign-extends the loaded dword to 64 bits. */
            FT_LA_LD_W_EMIT(&out, ft_gpr(dst), addr,
                             ft_mem_access_offset(fields, addr));
            return out - code;
        }
    }
#endif
    if (width == 16) {
        if (!ft_emit_load_rm16(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), src, 15, 0);
    } else {
        if (!ft_emit_load_rm32(&out, fields, pc, &src)) {
            return 0;
        }
        if (width == 64) {
            FT_LA_ADDI_W_EMIT(&out, ft_gpr(dst), src, 0);
        } else {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), src, 31, 0);
        }
    }
    return (out - code);
}

static int ft_emit_movsx8_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int dst;
    int addr;
    bool is64 = fields->kind == FT_MOVSX_R64_RM8;
    bool is16 = fields->kind == FT_MOVSX_R16_RM8;

    if (is64 != ft_rex_w(fields) ||
        (is16 && fields->prefix2 != dt_X86_PREFIX_OPSIZE) ||
        (!is16 && !is64 &&
         fields->prefix2 == dt_X86_PREFIX_OPSIZE)) {
        return 0;
    }
    dst = ft_modrm_reg_index(fields);
    if (dst >= GPR_NUM) {
        return 0;
    }
    if (is16) {
        if (fields->modrm_mod == 3) {
            bool src_high8 = ft_modrm_rm_is_high8(fields);
            int src = src_high8 ? ft_modrm_rm_high8_base_index(fields) :
                                  ft_modrm_rm_index(fields);

            if (src >= GPR_NUM) {
                return 0;
            }
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
            if (src_high8) {
                FT_LA_BSTRPICK_D_EMIT(&out, la_t0, ft_gpr(src), 15, 8);
                FT_LA_EXT_W_B_EMIT(&out, la_t0, la_t0);
            } else {
                FT_LA_EXT_W_B_EMIT(&out, la_t0, ft_gpr(src));
            }
#else
            if (src_high8) {
                FT_LA_BSTRPICK_D_EMIT(&out, la_t0, ft_gpr(src), 15, 8);
            } else {
                FT_LA_BSTRPICK_D_EMIT(&out, la_t0, ft_gpr(src), 7, 0);
            }
            FT_LA_SLLI_D_EMIT(&out, la_t0, la_t0, 56);
            FT_LA_SRAI_D_EMIT(&out, la_t0, la_t0, 56);
#endif
        } else if (ft_rip_relative_mem(fields)) {
            target_ulong target = pc + fields->size + fields->disp;

            if (!ft_emit_guest_addr(&out, la_t0, target)) {
                return 0;
            }
            FT_LA_LD_B_EMIT(&out, la_t0, la_t0, 0);
        } else {
            if (!ft_emit_mem_addr(&out, fields, &addr)) {
                return 0;
            }
            FT_LA_LD_B_EMIT(&out, la_t0, addr,
                             ft_mem_access_offset(fields, addr));
        }
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_t0, 15, 0);
        return out - code;
    }
    if (fields->modrm_mod == 3) {
        int src;

        if (!ft_emit_load_rm8(&out, fields, pc, &src)) {
            return 0;
        }
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        FT_LA_EXT_W_B_EMIT(&out, ft_gpr(dst), src);
#else
        FT_LA_SLLI_D_EMIT(&out, ft_gpr(dst), src, 56);
        FT_LA_SRAI_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 56);
#endif
    } else if (ft_rip_relative_mem(fields)) {
        target_ulong target = pc + fields->size + fields->disp;

        if (!ft_emit_guest_addr(&out, la_t0, target)) {
            return 0;
        }
        FT_LA_LD_B_EMIT(&out, ft_gpr(dst), la_t0, 0);
    } else {
        if (!ft_emit_mem_addr(&out, fields, &addr)) {
            return 0;
        }
        FT_LA_LD_B_EMIT(&out, ft_gpr(dst), addr,
                         ft_mem_access_offset(fields, addr));
    }
#if !defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    FT_LA_OR_EMIT(&out, ft_gpr(dst), ft_gpr(dst), la_zero);
#endif
    if (!is64) {
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
    }
    return (out - code);
}

static int ft_emit_movsx16_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int dst;
    int addr;
    bool is64 = fields->kind == FT_MOVSX_R64_RM16;
    bool is16 = fields->kind == FT_MOVSX_R16_RM16;

    if (is64 != ft_rex_w(fields) ||
        (is16 && fields->prefix2 != dt_X86_PREFIX_OPSIZE) ||
        (!is16 && !is64 &&
         fields->prefix2 == dt_X86_PREFIX_OPSIZE)) {
        return 0;
    }
    dst = ft_modrm_reg_index(fields);
    if (dst >= GPR_NUM) {
        return 0;
    }
    if (is16) {
        if (fields->modrm_mod == 3) {
            int src = ft_modrm_rm_index(fields);

            if (src >= GPR_NUM) {
                return 0;
            }
            FT_LA_BSTRPICK_D_EMIT(&out, la_t0, ft_gpr(src), 15, 0);
        } else if (ft_rip_relative_mem(fields)) {
            target_ulong target = pc + fields->size + fields->disp;

            if (!ft_emit_guest_addr(&out, la_t0, target)) {
                return 0;
            }
            FT_LA_LD_H_EMIT(&out, la_t0, la_t0, 0);
        } else {
            if (!ft_emit_mem_addr(&out, fields, &addr)) {
                return 0;
            }
            FT_LA_LD_H_EMIT(&out, la_t0, addr,
                             ft_mem_access_offset(fields, addr));
        }
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_t0, 15, 0);
        return out - code;
    }
    if (fields->modrm_mod == 3) {
        int src = ft_modrm_rm_index(fields);

        if (src >= GPR_NUM) {
            return 0;
        }
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        FT_LA_EXT_W_H_EMIT(&out, ft_gpr(dst), ft_gpr(src));
#else
        FT_LA_SLLI_D_EMIT(&out, ft_gpr(dst), ft_gpr(src), 48);
        FT_LA_SRAI_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 48);
#endif
    } else if (ft_rip_relative_mem(fields)) {
        target_ulong target = pc + fields->size + fields->disp;

        if (!ft_emit_guest_addr(&out, la_t0, target)) {
            return 0;
        }
        FT_LA_LD_H_EMIT(&out, ft_gpr(dst), la_t0, 0);
    } else {
        if (!ft_emit_mem_addr(&out, fields, &addr)) {
            return 0;
        }
        FT_LA_LD_H_EMIT(&out, ft_gpr(dst), addr,
                         ft_mem_access_offset(fields, addr));
    }
#if !defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    FT_LA_OR_EMIT(&out, ft_gpr(dst), ft_gpr(dst), la_zero);
#endif
    if (!is64) {
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
    }
    return (out - code);
}

static int ft_emit_movzx16_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    target_ulong target;
    int dst;

    dst = ft_modrm_reg_index(fields);
    if (dst >= GPR_NUM) {
        return 0;
    }
    if (fields->modrm_mod == 3) {
        int src = ft_modrm_rm_index(fields);

        if (src >= GPR_NUM) {
            return 0;
        }
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(src), 15, 0);
    } else if (ft_rip_relative_mem(fields)) {
        target = pc + fields->size + fields->disp;
        if (!ft_emit_guest_addr(&out, la_t0, target)) {
            return 0;
        }
        FT_LA_LD_HU_EMIT(&out, ft_gpr(dst), la_t0, 0);
    } else {
        int addr;

        if (!ft_emit_mem_addr(&out, fields, &addr)) {
            return 0;
        }
        FT_LA_LD_HU_EMIT(&out, ft_gpr(dst), addr,
                          ft_mem_access_offset(fields, addr));
    }
    return (out - code);
}

static int ft_emit_movzx8_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int dst;
    bool is16 = fields->kind == FT_MOVZX_R16_RM8;

    dst = ft_modrm_reg_index(fields);
    if (dst >= GPR_NUM) {
        return 0;
    }
    if (fields->modrm_mod == 3) {
        bool src_high8 = ft_modrm_rm_is_high8(fields);
        int src = src_high8 ? ft_modrm_rm_high8_base_index(fields) :
                              ft_modrm_rm_index(fields);

        if (src >= GPR_NUM) {
            return 0;
        }
        if (is16) {
            if (!src_high8 && src == dst) {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_zero, 15, 8);
                return out - code;
            }
            if (src_high8) {
                FT_LA_BSTRPICK_D_EMIT(&out, la_t0, ft_gpr(src), 15, 8);
            } else {
                FT_LA_BSTRPICK_D_EMIT(&out, la_t0, ft_gpr(src), 7, 0);
            }
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_t0, 15, 0);
        } else if (src_high8) {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(src), 15, 8);
        } else {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(src), 7, 0);
        }
        return (out - code);
    }

    {
        int addr;

        if (ft_rip_relative_mem(fields)) {
            target_ulong target = pc + fields->size + fields->disp;

            if (!ft_emit_guest_addr(&out, la_t0, target)) {
                return 0;
            }
            if (is16) {
                FT_LA_LD_BU_EMIT(&out, la_t0, la_t0, 0);
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_t0, 15, 0);
            } else {
                FT_LA_LD_BU_EMIT(&out, ft_gpr(dst), la_t0, 0);
            }
            return (out - code);
        }
        if (!ft_emit_mem_addr(&out, fields, &addr)) {
            return 0;
        }
        if (is16) {
            FT_LA_LD_BU_EMIT(&out, la_t0, addr,
                             ft_mem_access_offset(fields, addr));
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_t0, 15, 0);
        } else {
            FT_LA_LD_BU_EMIT(&out, ft_gpr(dst), addr,
                             ft_mem_access_offset(fields, addr));
        }
    }
    return (out - code);
}

static int ft_emit_sign_extend_acc_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;

    switch (fields->kind) {
    case FT_CDQE:
        if (!ft_rex_w(fields)) {
            return 0;
        }
        FT_LA_ADDI_W_EMIT(&out, ft_gpr(rax_index), ft_gpr(rax_index), 0);
        break;
    case FT_CQO:
        if (!ft_rex_w(fields)) {
            return 0;
        }
        FT_LA_SRAI_D_EMIT(&out, ft_gpr(rdx_index), ft_gpr(rax_index), 63);
        break;
    case FT_CBW:
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        FT_LA_EXT_W_B_EMIT(&out, la_t0, ft_gpr(rax_index));
#else
        FT_LA_SLLI_D_EMIT(&out, la_t0, ft_gpr(rax_index), 56);
        FT_LA_SRAI_D_EMIT(&out, la_t0, la_t0, 56);
#endif
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(rax_index), la_t0, 15, 0);
        break;
    case FT_CWDE:
#ifdef QUICKTRANS_LATU_I386
        /* EAX is the full guest register in an i386 build. */
        FT_LA_EXT_W_H_EMIT(&out, ft_gpr(rax_index), ft_gpr(rax_index));
        break;
#endif
#if defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
        if (ft_omit_gpr_zext32(fields)) {
            /* Low 32 bits are the complete CWDE result; EXT does not set
             * guest flags. Avoid the temporary-to-RAX copy when highs die. */
            FT_LA_EXT_W_H_EMIT(&out, ft_gpr(rax_index), ft_gpr(rax_index));
            break;
        }
#endif
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        FT_LA_EXT_W_H_EMIT(&out, la_t0, ft_gpr(rax_index));
#else
        FT_LA_SLLI_D_EMIT(&out, la_t0, ft_gpr(rax_index), 48);
        FT_LA_SRAI_D_EMIT(&out, la_t0, la_t0, 48);
#endif
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(rax_index), la_t0, 31, 0);
        break;
    case FT_CWD:
        FT_LA_SLLI_D_EMIT(&out, la_t0, ft_gpr(rax_index), 48);
        FT_LA_SRAI_D_EMIT(&out, la_t0, la_t0, 63);
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(rdx_index), la_t0, 15, 0);
        break;
    case FT_CDQ:
        FT_LA_SRAI_W_EMIT(&out, ft_gpr(rdx_index),
                          ft_gpr(rax_index), 31);
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(rdx_index),
                              ft_gpr(rdx_index), 31, 0);
        break;
    default:
        return 0;
    }
    return (out - code);
}

static int ft_emit_xlat_template(const FastTemplateFields *fields,
                                 TranslationBlock *tb, target_ulong pc,
                                 uint32_t *code)
{
#ifdef QUICKTRANS_LATU
    uint32_t *out = code;

    (void)tb;
    (void)pc;

#ifdef QUICKTRANS_LATU_I386
    int segment = fields->segment < 0 ? ds_index : fields->segment;

    ft_emit_load_env(&out, la_t1, offsetof(CPUX86State, segs[segment].base),
                     FT_LA_LD_TARGET);
    FT_LA_BSTRPICK_D_EMIT(&out, la_t0, ft_gpr(rax_index), 7, 0);
    if (fields->addr16) {
        FT_LA_ADD_D_EMIT(&out, la_t0, ft_gpr(rbx_index), la_t0);
        FT_LA_BSTRPICK_D_EMIT(&out, la_t0, la_t0, 15, 0);
    } else {
        FT_LA_ADD_D_EMIT(&out, la_t1, la_t1, ft_gpr(rbx_index));
    }
    ft_emit_segment_sum(&out, la_t0, la_t0, la_t1);
    FT_LA_LD_BU_EMIT(&out, la_t0, la_t0, 0);
#else
    if (fields->prefix0 != 0 ||
        (fields->prefix2 != 0 && fields->prefix2 != dt_X86_PREFIX_OPSIZE) ||
        fields->segment >= 0) {
        return 0;
    }

    FT_LA_BSTRPICK_D_EMIT(&out, la_t0, ft_gpr(rax_index), 7, 0);
    if (fields->addr32) {
        FT_LA_ADD_D_EMIT(&out, la_t0, ft_gpr(rbx_index), la_t0);
        FT_LA_BSTRPICK_D_EMIT(&out, la_t0, la_t0, 31, 0);
        FT_LA_LD_BU_EMIT(&out, la_t0, la_t0, 0);
    } else {
        FT_LA_LDX_BU_EMIT(&out, la_t0, ft_gpr(rbx_index), la_t0);
    }
#endif
    FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(rax_index), la_t0, 7, 0);
    return (out - code);
#else
    uint32_t *out = code;

    bool compat = tb && !(tb->flags & HF_CS64_MASK);
    int seg = fields->segment;
    (void)pc;

    FT_LA_BSTRPICK_D_EMIT(&out, la_t0, ft_gpr(rax_index), 7, 0);
    if (fields->addr64 && seg != R_FS && seg != R_GS) {
        FT_LA_LDX_BU_EMIT(&out, la_t0, ft_gpr(rbx_index), la_t0);
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(rax_index), la_t0, 7, 0);
        return out - code;
    }
    FT_LA_ADD_D_EMIT(&out, la_t0, ft_gpr(rbx_index), la_t0);
    if (fields->addr16 || fields->addr32) {
        FT_LA_BSTRPICK_D_EMIT(&out, la_t0, la_t0, fields->addr16 ? 15 : 31, 0);
    }
    if (compat && seg < 0) {
        seg = R_DS;
    }
    if ((compat && seg >= 0) || seg == R_FS || seg == R_GS) {
        ft_emit_load_env(&out, la_t1, offsetof(CPUX86State, segs[seg].base),
                         FT_LA_OPCODE_LD_D);
        FT_LA_ADD_D_EMIT(&out, la_t0, la_t0, la_t1);
        if (compat) {
            FT_LA_BSTRPICK_D_EMIT(&out, la_t0, la_t0, 31, 0);
        }
    }
    FT_LA_LD_BU_EMIT(&out, la_t0, la_t0, 0);
    FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(rax_index), la_t0, 7, 0);
    return (out - code);
#endif
}

static int ft_emit_xchg_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;

    /* LATU nonparallel TBs may use load/store, as the legacy translator does.
     * clone(CLONE_VM) sets CF_PARALLEL and flushes TBs before starting a thread.
     * Keep the guest register unchanged until the store succeeds. */

    switch (fields->kind) {
    case FT_XCHG_RM64_R64:
    case FT_XCHG_RM32_R32:
    {
        int dst;
        int src;
        bool is64 = fields->kind == FT_XCHG_RM64_R64;
        bool is16 = !is64 && fields->prefix2 == dt_X86_PREFIX_OPSIZE;

        if (is64 != ft_rex_w(fields)) {
            return 0;
        }
        src = ft_modrm_reg_index(fields);
        if (src >= GPR_NUM) {
            return 0;
        }
        if (fields->modrm_mod == 3) {
            dst = ft_modrm_rm_index(fields);
            if (dst >= GPR_NUM) {
                return 0;
            }
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
            if ((is16 || is64) && dst == src &&
                fields->prefix0 != dt_X86_PREFIX_LOCK) {
                FT_LA_NOP_EMIT(&out);
                break;
            }
            if (!is64 && !is16 && dst == src &&
                fields->prefix0 != dt_X86_PREFIX_LOCK &&
                fields->segment < 0 && (tb->flags & HF_CS64_MASK)) {
                /* ModRM self-XCHG still writes r32, unlike opcode 90 NOP.
                 * Keep its required zero extension, but no exchange copy.
                 */
                FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
                break;
            }
#endif
            FT_LA_OR_EMIT(&out, la_t1, ft_gpr(dst), la_zero);
            if (is16) {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), ft_gpr(src), 15, 0);
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(src), la_t1, 15, 0);
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
            } else if (!is64) {
                FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(src), 31, 0);
                FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(src), la_t1, 31, 0);
#endif
            } else {
                FT_LA_OR_EMIT(&out, ft_gpr(dst), ft_gpr(src), la_zero);
                if (!is64) {
                    FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst),
                                          ft_gpr(dst), 31, 0);
                    FT_LA_OR_EMIT(&out, ft_gpr(src), la_t1, la_zero);
                    FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(src),
                                          ft_gpr(src), 31, 0);
                } else {
                    FT_LA_OR_EMIT(&out, ft_gpr(src), la_t1, la_zero);
                }
            }
        } else {
            int addr;

            if (!ft_emit_rmw_addr(&out, fields, pc, &addr, la_t4)) {
                return 0;
            }
            ft_preserve_cmpxchg_addr(&out, &addr);
            if (is64) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
                if (fields->atomic_no_barrier) {
                    FT_LA_LD_D_EMIT(&out, la_t1, addr, 0);
                    FT_LA_ST_D_EMIT(&out, ft_gpr(src), addr, 0);
                } else {
                    ft_emit_atomic_op(&out, fields, FT_LA_OPCODE_AMSWAP_DB_D,
                                   la_t1, ft_gpr(src), addr);
                }
#else
                ft_emit_atomic_op(&out, fields, FT_LA_OPCODE_AMSWAP_DB_D,
                                   la_t1, ft_gpr(src), addr);
#endif
                FT_LA_OR_EMIT(&out, ft_gpr(src), la_t1, la_zero);
            } else if (is16) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
                if (fields->atomic_no_barrier) {
                    FT_LA_LD_HU_EMIT(&out, la_t1, addr, 0);
                    FT_LA_ST_H_EMIT(&out, ft_gpr(src), addr, 0);
                } else {
                    ft_emit_atomic_op(&out, fields, FT_LA_OPCODE_AMSWAP_DB_H,
                                   la_t1, ft_gpr(src), addr);
                }
#else
                FT_LA_BSTRPICK_D_EMIT(&out, la_t2, ft_gpr(src), 15, 0);
                ft_emit_atomic_op(&out, fields, FT_LA_OPCODE_AMSWAP_DB_H,
                                   la_t1, la_t2, addr);
#endif
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(src), la_t1, 15, 0);
            } else {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
                if (fields->atomic_no_barrier) {
                    FT_LA_LD_WU_EMIT(&out, la_t1, addr, 0);
                    FT_LA_ST_W_EMIT(&out, ft_gpr(src), addr, 0);
                } else {
                    ft_emit_atomic_op(&out, fields, FT_LA_OPCODE_AMSWAP_DB_W,
                                   la_t1, ft_gpr(src), addr);
                }
#else
                ft_emit_atomic_op(&out, fields, FT_LA_OPCODE_AMSWAP_DB_W,
                                   la_t1, ft_gpr(src), addr);
#endif
                FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(src), la_t1, 31, 0);
            }
        }
        break;
    }
    case FT_XCHG_RM8_R8:
    {
        int addr;
        int src_reg;
        int src_val;
        int dst_val;

        if (fields->modrm_mod == 3) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
            if (ft_modrm_reg_index(fields) == ft_modrm_rm_index(fields) &&
                fields->prefix0 != dt_X86_PREFIX_LOCK) {
                FT_LA_NOP_EMIT(&out);
                break;
            }
            /* Without REX, codes n and n+4 select the two bytes of one GPR. */
            if (fields->rex < 0 && (fields->modrm_reg ^ fields->modrm_rm) == 4 &&
                fields->prefix0 != dt_X86_PREFIX_LOCK) {
                int reg = ft_gpr(fields->modrm_reg & 3);

                FT_LA_REVB_2H_EMIT(&out, la_t1, reg);
                FT_LA_BSTRINS_D_EMIT(&out, reg, la_t1, 15, 0);
                break;
            }
#endif
            if (!ft_emit_load_rm8(&out, fields, pc, &dst_val)) {
                return 0;
            }
            FT_LA_OR_EMIT(&out, la_t2, dst_val, la_zero);
            if (ft_modrm_reg_is_high8(fields)) {
                src_reg = ft_modrm_reg_high8_base_index(fields);
                if (src_reg >= GPR_NUM) {
                    return 0;
                }
                FT_LA_SRLI_D_EMIT(&out, la_t1, ft_gpr(src_reg), 8);
            } else {
                src_reg = ft_modrm_reg_index(fields);
                if (src_reg >= GPR_NUM) {
                    return 0;
                }
                FT_LA_OR_EMIT(&out, la_t1, ft_gpr(src_reg), la_zero);
            }
            if (!ft_emit_store_rm8(&out, fields, pc, la_t1)) {
                return 0;
            }
            if (ft_modrm_reg_is_high8(fields)) {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(src_reg), la_t2, 15, 8);
            } else {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(src_reg), la_t2, 7, 0);
            }
            break;
        }
        if (ft_modrm_reg_is_high8(fields)) {
            src_reg = ft_modrm_reg_high8_base_index(fields);
            if (src_reg >= GPR_NUM) {
                return 0;
            }
            FT_LA_SRLI_D_EMIT(&out, la_t1, ft_gpr(src_reg), 8);
        } else {
            src_reg = ft_modrm_reg_index(fields);
            if (src_reg >= GPR_NUM) {
                return 0;
            }
            FT_LA_OR_EMIT(&out, la_t1, ft_gpr(src_reg), la_zero);
        }
        FT_LA_ANDI_EMIT(&out, la_t2, la_t1, 0xff);
        src_val = la_t2;
        if (!ft_emit_rmw_addr(&out, fields, pc, &addr, la_t4)) {
            return 0;
        }
        ft_preserve_cmpxchg_addr(&out, &addr);
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (fields->atomic_no_barrier) {
            FT_LA_LD_BU_EMIT(&out, la_t1, addr, 0);
            FT_LA_ST_B_EMIT(&out, src_val, addr, 0);
        } else
#endif
        {
            ft_emit_atomic_op(&out, fields, FT_LA_OPCODE_AMSWAP_DB_B,
                               la_t1, src_val, addr);
        }
        if (ft_modrm_reg_is_high8(fields)) {
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(src_reg), la_t1, 15, 8);
        } else {
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(src_reg), la_t1, 7, 0);
        }
        break;
    }
    case FT_XCHG_R64_RAX:
    case FT_XCHG_R32_EAX:
    {
        int reg;

        if ((fields->kind == FT_XCHG_R64_RAX) != ft_rex_w(fields)) {
            return 0;
        }
        reg = ft_rex_base_from_opcode(fields->rex, fields->opcode0);
        if (reg <= 0 || reg >= GPR_NUM) {
            return 0;
        }
        FT_LA_OR_EMIT(&out, la_t1, ft_gpr(reg), la_zero);
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        if (!ft_rex_w(fields)) {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(reg), ft_gpr(rax_index), 31, 0);
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(rax_index), la_t1, 31, 0);
            break;
        }
#endif
        FT_LA_OR_EMIT(&out, ft_gpr(reg), ft_gpr(rax_index), la_zero);
        if (!ft_rex_w(fields)) {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(reg),
                                  ft_gpr(reg), 31, 0);
        }
        FT_LA_OR_EMIT(&out, ft_gpr(rax_index), la_t1, la_zero);
        if (!ft_rex_w(fields)) {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(rax_index),
                                  ft_gpr(rax_index), 31, 0);
        }
        break;
    }
    case FT_XCHG_R16_AX:
    {
        int reg = ft_rex_base_from_opcode(fields->rex, fields->opcode0);

        if (ft_rex_w(fields) || reg <= 0 || reg >= GPR_NUM) {
            return 0;
        }
        FT_LA_OR_EMIT(&out, la_t1, ft_gpr(rax_index), la_zero);
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(rax_index), ft_gpr(reg), 15, 0);
#else
        FT_LA_OR_EMIT(&out, la_t2, ft_gpr(reg), la_zero);
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(rax_index), la_t2, 15, 0);
#endif
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(reg), la_t1, 15, 0);
        break;
    }
    default:
        return 0;
    }

    return (out - code);
}

#if defined(QUICKTRANS_LATU) != defined(CONFIG_SOFTMMU)
static bool ft_emit_unary_memory(uint32_t **out,
                                 const FastTemplateFields *fields,
                                 target_ulong pc, int width,
                                 int operation);
#endif

static int ft_emit_not_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int dst;

    if ((fields->kind == FT_NOT_RM64) != ft_rex_w(fields) ||
        fields->modrm_reg != 2) {
        return 0;
    }

    if (fields->prefix0 == dt_X86_PREFIX_LOCK) {
        FastBranchLabel retry = { 0 };
        FastBranchLabel done = { 0 };
        FastBranchFixup retry_fixup;
        FastBranchFixup done_fixup;
        int width = fields->kind == FT_NOT_RM64 ? 64 :
                    fields->kind == FT_NOT_RM32 ? 32 :
                    fields->kind == FT_NOT_RM16 ? 16 : 8;
        int addr;
        int old;

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (fields->modrm_mod != 3 && fields->atomic_no_barrier &&
            (option_aot || (width < 32 && ft_can_store_private_lock_width(width)))) {
            return ft_emit_unary_memory(&out, fields, pc, width,
                                        dt_X86_INS_NOT) ? out - code : 0;
        }
#elif defined(CONFIG_SOFTMMU)
        if (ft_is_serial_lock(fields)) {
            return ft_emit_unary_memory(&out, fields, pc, width, dt_X86_INS_NOT) ? out - code : 0;
        }
#endif
        if (fields->modrm_mod == 3 ||
            !ft_emit_rmw_addr(&out, fields, pc, &addr, la_t4)) {
            return 0;
        }
        ft_preserve_cmpxchg_addr(&out, &addr);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        FT_LA_OR_EMIT(&out, la_t4, addr, la_zero);
        FT_LA_ADDI_D_EMIT(&out, la_t2, la_zero, -1);
        ft_emit_lock_update(&out, fields, width, FT_LOCK_XOR);
        return out - code;
#endif
        if (width == 32 || width == 64) {
            FT_LA_ADDI_D_EMIT(&out, la_t2, la_zero, -1);
            ft_emit_atomic_op(&out, fields,
                              width == 64 ? FT_LA_OPCODE_AMXOR_DB_D : FT_LA_OPCODE_AMXOR_DB_W,
                              addr == la_t0 ? la_t1 : la_t0, la_t2, addr);
            return out - code;
        }

        old = addr == la_t0 ? la_t3 : la_t0;
        if (width == 8) {
            FT_LA_LD_BU_EMIT(&out, old, addr, 0);
        } else {
            FT_LA_LD_HU_EMIT(&out, old, addr, 0);
        }
        ft_bind_branch_label(&retry, out);
        FT_LA_NOR_EMIT(&out, la_t2, old, la_zero);
        FT_LA_OR_EMIT(&out, la_t1, old, la_zero);
        ft_emit_atomic_op(&out, fields,
                              width == 8 ? FT_LA_OPCODE_AMCAS_DB_B : FT_LA_OPCODE_AMCAS_DB_H,
                              la_t1, la_t2, addr);
        ft_emit_zero_extend_atomic_old(&out, la_t1, width);
        ft_emit_branch_placeholder(&out, &done_fixup, FT_BRANCH_BEQ,
                                   la_t1, old, &done);
        FT_LA_OR_EMIT(&out, old, la_t1, la_zero);
        ft_emit_branch_placeholder(&out, &retry_fixup, FT_BRANCH_B,
                                   0, 0, &retry);
        ft_bind_branch_label(&done, out);
        ft_resolve_branch_fixup(&done_fixup);
        ft_resolve_branch_fixup(&retry_fixup);
        return out - code;
    }

#if defined(QUICKTRANS_LATU) && defined(TARGET_X86_64) && !defined(CONFIG_SOFTMMU)
    /* ModRM 00 /2 101 is the RIP-relative memory form of NOT. */
    if (fields->modrm == 0x15 && !fields->addr32 && fields->segment < 0) {
        target_ulong address = pc + fields->size + fields->disp;
        int offset = ft_simm12_field(address);
        uint32_t load;
        uint32_t store;

        switch (fields->kind) {
        case FT_NOT_RM8:
            load = FT_LA_OPCODE_LD_BU;
            store = FT_LA_OPCODE_ST_B;
            break;
        case FT_NOT_RM16:
            load = FT_LA_OPCODE_LD_HU;
            store = FT_LA_OPCODE_ST_H;
            break;
        case FT_NOT_RM32:
            load = FT_LA_OPCODE_LD_WU;
            store = FT_LA_OPCODE_ST_W;
            break;
        case FT_NOT_RM64:
            load = FT_LA_OPCODE_LD_D;
            store = FT_LA_OPCODE_ST_D;
            break;
        default:
            return 0;
        }
        if (!ft_emit_guest_addr(&out, la_t1, address - offset)) {
            return 0;
        }
        ft_emit_raw(&out, ft_gpr3_imm12(load, la_t2, la_t1, offset));
        FT_LA_NOR_EMIT(&out, la_t2, la_t2, la_zero);
        ft_emit_raw(&out, ft_gpr3_imm12(store, la_t2, la_t1, offset));
        return out - code;
    }
#endif
    switch (fields->kind) {
    case FT_NOT_RM8:
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (fields->modrm_mod == 3 && !ft_modrm_rm_is_high8(fields)) {
            dst = ft_modrm_rm_index(fields);
            if (dst >= GPR_NUM) {
                return 0;
            }
            /* Flip only the low byte, preserving the rest of the guest GPR. */
            FT_LA_XORI_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 0xff);
            break;
        }
#endif
        if (!ft_emit_load_rm8(&out, fields, pc, &dst)) {
            return 0;
        }
        FT_LA_NOR_EMIT(&out, la_t2, dst, la_zero);
        if (!ft_emit_store_rm8(&out, fields, pc, la_t2)) {
            return 0;
        }
        break;
    case FT_NOT_RM16:
        if (!ft_emit_load_rm16(&out, fields, pc, &dst)) {
            return 0;
        }
        FT_LA_NOR_EMIT(&out, la_t2, dst, la_zero);
        if (!ft_emit_store_rm16(&out, fields, pc, la_t2)) {
            return 0;
        }
        break;
    case FT_NOT_RM32:
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        if (fields->modrm_mod == 3) {
            dst = ft_modrm_rm_index(fields);
            if (dst >= GPR_NUM) {
                return 0;
            }
            FT_LA_NOR_EMIT(&out, ft_gpr(dst), ft_gpr(dst), la_zero);
            if (!ft_omit_gpr_zext32(fields)) {
                FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
            }
            break;
        }
#endif
        if (!ft_emit_load_rm32(&out, fields, pc, &dst)) {
            return 0;
        }
        FT_LA_NOR_EMIT(&out, la_t2, dst, la_zero);
        if (!ft_emit_store_rm32(&out, fields, pc, la_t2, true)) {
            return 0;
        }
        break;
    case FT_NOT_RM64:
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        if (fields->modrm_mod == 3) {
            dst = ft_modrm_rm_index(fields);
            if (dst >= GPR_NUM) {
                return 0;
            }
            FT_LA_NOR_EMIT(&out, ft_gpr(dst), ft_gpr(dst), la_zero);
            break;
        }
#endif
        if (!ft_emit_load_rm64(&out, fields, pc, &dst)) {
            return 0;
        }
        FT_LA_NOR_EMIT(&out, la_t2, dst, la_zero);
        if (!ft_emit_store_rm64(&out, fields, pc, la_t2)) {
            return 0;
        }
        break;
    default:
        return 0;
    }

    return (out - code);
}

#if defined(QUICKTRANS_LATU) != defined(CONFIG_SOFTMMU)
/* A unary memory operation must not commit flags before its store.
 * Keep the original value and effective address until the store succeeds. */
static bool ft_emit_unary_memory(uint32_t **out,
                                 const FastTemplateFields *fields,
                                 target_ulong pc, int width,
                                 int operation)
{
    bool is_neg = operation == dt_X86_INS_NEG;
    bool is_inc = operation == dt_X86_INS_INC;
#ifdef CONFIG_SOFTMMU
    const int input = la_a0, result = la_a1;
#else
    const int input = la_t3, result = la_t2;
#endif
    int addr, offset;
    uint32_t flag_op;

    if (!ft_emit_rip_or_mem_addr(out, fields, pc, &addr)) {
        return false;
    }
    offset = ft_mem_access_offset(fields, addr);
    if (addr == result || addr == input) {
        FT_LA_OR_EMIT(out, la_t4, addr, la_zero);
        addr = la_t4;
    }
    switch (width) {
    case 8: FT_LA_LD_BU_EMIT(out, input, addr, offset); break;
    case 16: FT_LA_LD_HU_EMIT(out, input, addr, offset); break;
    case 32: FT_LA_LD_WU_EMIT(out, input, addr, offset); break;
    case 64: FT_LA_LD_D_EMIT(out, input, addr, offset); break;
    default: return false;
    }
    if (operation == dt_X86_INS_NOT) {
        FT_LA_NOR_EMIT(out, result, input, la_zero);
        flag_op = 0;
    } else if (is_neg) {
        ft_emit_raw(out, ft_gpr3(width == 64 ? FT_LA_OPCODE_SUB_D :
                                             FT_LA_OPCODE_SUB_W,
                               result, la_zero, input));
        flag_op = width == 64 ? FT_LA_OPCODE_X86SUB_D :
                  width == 32 ? FT_LA_OPCODE_X86SUB_W :
                  width == 16 ? FT_LA_OPCODE_X86SUB_H : FT_LA_OPCODE_X86SUB_B;
    } else {
        ft_emit_raw(out, ft_gpr3_imm12(width == 64 ? FT_LA_OPCODE_ADDI_D :
                                                   FT_LA_OPCODE_ADDI_W,
                                     result, input, is_inc ? 1 : -1));
        flag_op = is_inc ?
                  (width == 64 ? FT_LA_OPCODE_X86INC_D :
                   width == 32 ? FT_LA_OPCODE_X86INC_W :
                   width == 16 ? FT_LA_OPCODE_X86INC_H : FT_LA_OPCODE_X86INC_B) :
                  (width == 64 ? FT_LA_OPCODE_X86DEC_D :
                   width == 32 ? FT_LA_OPCODE_X86DEC_W :
                   width == 16 ? FT_LA_OPCODE_X86DEC_H : FT_LA_OPCODE_X86DEC_B);
    }
    switch (width) {
    case 8: FT_LA_ST_B_EMIT(out, result, addr, offset); break;
    case 16: FT_LA_ST_H_EMIT(out, result, addr, offset); break;
    case 32: FT_LA_ST_W_EMIT(out, result, addr, offset); break;
    case 64: FT_LA_ST_D_EMIT(out, result, addr, offset); break;
    }
    if (flag_op && !fields->skip_flags) {
        ft_emit_raw(out, ft_gpr2(flag_op, is_neg ? la_zero : input,
                               is_neg ? input : la_zero));
    }
    return true;
}
#endif

static int ft_emit_neg_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int src;

#if defined(QUICKTRANS_LATU) != defined(CONFIG_SOFTMMU)
    if (fields->modrm_mod != 3) {
        int width = fields->kind == FT_NEG_RM64 ? 64 :
                    fields->kind == FT_NEG_RM32 ? 32 :
                    fields->kind == FT_NEG_RM16 ? 16 :
                    fields->kind == FT_NEG_RM8 ? 8 : 0;
        if (!width || fields->modrm_reg != 3 ||
            ft_rex_w(fields) != (width == 64)) {
            return 0;
        }
        bool unlocked = fields->prefix0 != dt_X86_PREFIX_LOCK;
#ifdef QUICKTRANS_LATU
        unlocked |= fields->atomic_no_barrier &&
                    (option_aot || ft_can_store_private_lock_width(width));
#elif defined(CONFIG_SOFTMMU)
        unlocked |= ft_is_serial_lock(fields);
#endif
        if (unlocked) {
            return ft_emit_unary_memory(&out, fields, pc, width,
                                        dt_X86_INS_NEG) ? out - code : 0;
        }
    }
#endif
    if (fields->prefix0 == dt_X86_PREFIX_LOCK) {
        FastBranchLabel retry = { 0 };
        FastBranchLabel done = { 0 };
        FastBranchFixup retry_fixup;
        FastBranchFixup done_fixup;
        int width = fields->kind == FT_NEG_RM64 ? 64 :
                    fields->kind == FT_NEG_RM32 ? 32 :
                    fields->kind == FT_NEG_RM16 ? 16 :
                    fields->kind == FT_NEG_RM8 ? 8 : 0;
        uint32_t flag_op = width == 64 ? FT_LA_OPCODE_X86SUB_D :
                           width == 32 ? FT_LA_OPCODE_X86SUB_W :
                           width == 16 ? FT_LA_OPCODE_X86SUB_H :
                                         FT_LA_OPCODE_X86SUB_B;
        uint32_t cas_op = width == 64 ? FT_LA_OPCODE_AMCAS_DB_D :
                          width == 32 ? FT_LA_OPCODE_AMCAS_DB_W :
                          width == 16 ? FT_LA_OPCODE_AMCAS_DB_H :
                                        FT_LA_OPCODE_AMCAS_DB_B;
        int addr;
        int old;

        if (!width || (width == 64) != ft_rex_w(fields) ||
            fields->modrm_reg != 3 || fields->modrm_mod == 3 ||
            !ft_emit_rmw_addr(&out, fields, pc, &addr, la_t4)) {
            return 0;
        }
        ft_preserve_cmpxchg_addr(&out, &addr);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        FT_LA_OR_EMIT(&out, la_t4, addr, la_zero);
        FT_LA_OR_EMIT(&out, la_t2, la_zero, la_zero);
        ft_emit_lock_update(&out, fields, width, FT_LOCK_ADD);
        if (!fields->skip_flags) {
            ft_emit_raw(&out, ft_gpr2(flag_op, la_zero, la_t3));
        }
        return out - code;
#endif
        old = addr == la_t0 ? la_t3 : la_t0;
        if (width == 64) {
            FT_LA_LD_D_EMIT(&out, old, addr, 0);
        } else if (width == 32) {
            FT_LA_LD_WU_EMIT(&out, old, addr, 0);
        } else if (width == 16) {
            FT_LA_LD_HU_EMIT(&out, old, addr, 0);
        } else {
            FT_LA_LD_BU_EMIT(&out, old, addr, 0);
        }
        ft_bind_branch_label(&retry, out);
        ft_emit_raw(&out,
                    ft_gpr3(width == 64 ? FT_LA_OPCODE_SUB_D :
                                          FT_LA_OPCODE_SUB_W,
                            la_t2, la_zero, old));
        FT_LA_OR_EMIT(&out, la_t1, old, la_zero);
        ft_emit_atomic_op(&out, fields, cas_op, la_t1, la_t2, addr);
        ft_emit_zero_extend_atomic_old(&out, la_t1, width);
        ft_emit_branch_placeholder(&out, &done_fixup, FT_BRANCH_BEQ,
                                   la_t1, old, &done);
        FT_LA_OR_EMIT(&out, old, la_t1, la_zero);
        ft_emit_branch_placeholder(&out, &retry_fixup, FT_BRANCH_B,
                                   0, 0, &retry);
        ft_bind_branch_label(&done, out);
        ft_resolve_branch_fixup(&done_fixup);
        ft_resolve_branch_fixup(&retry_fixup);
        if (!fields->skip_flags) {
            ft_emit_raw(&out, ft_gpr2(flag_op, la_zero, old));
        }
        return out - code;
    }

    switch (fields->kind) {
    case FT_NEG_RM64:
        if (!ft_rex_w(fields) || fields->modrm_reg != 3 ||
            !ft_emit_load_rm64(&out, fields, pc, &src)) {
            return 0;
        }
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        if (fields->modrm_mod == 3) {
            int dst = ft_modrm_rm_index(fields);

            /* The flag-only X86SUB accepts zero as its left operand, as in
             * the LOCK path above. Read the source before writing dst. */
            FT_FLAG2(FT_LA_OPCODE_X86SUB_D, la_zero, src);
            FT_LA_SUB_D_EMIT(&out, ft_gpr(dst), la_zero, src);
            break;
        }
#endif
        FT_LA_OR_EMIT(&out, la_t1, la_zero, la_zero);
        FT_FLAG2(FT_LA_OPCODE_X86SUB_D, la_t1, src);
        FT_LA_SUB_D_EMIT(&out, la_t2, la_zero, src);
        if (!ft_emit_store_rm64(&out, fields, pc, la_t2)) {
            return 0;
        }
        break;
    case FT_NEG_RM32:
        if (ft_rex_w(fields) || fields->modrm_reg != 3 ||
            !ft_emit_load_rm32(&out, fields, pc, &src)) {
            return 0;
        }
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        if (fields->modrm_mod == 3) {
            int dst = ft_modrm_rm_index(fields);

            /* The flag-only X86SUB accepts zero as its left operand, as in
             * the LOCK path above. Read the source before writing dst. */
            FT_FLAG2(FT_LA_OPCODE_X86SUB_W, la_zero, src);
            FT_LA_SUB_W_EMIT(&out, ft_gpr(dst), la_zero, src);
            if (!ft_omit_gpr_zext32(fields)) {
                FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
            }
            break;
        }
#endif
        FT_LA_OR_EMIT(&out, la_t1, la_zero, la_zero);
        FT_FLAG2(FT_LA_OPCODE_X86SUB_W, la_t1, src);
        FT_LA_SUB_W_EMIT(&out, la_t2, la_zero, src);
        if (!ft_emit_store_rm32(&out, fields, pc, la_t2, true)) {
            return 0;
        }
        break;
    case FT_NEG_RM16:
        if (ft_rex_w(fields) || fields->modrm_reg != 3 ||
            !ft_emit_load_rm16(&out, fields, pc, &src)) {
            return 0;
        }
#ifdef QUICKTRANS_LATU
        FT_FLAG2(FT_LA_OPCODE_X86SUB_H, la_zero, src);
#else
        FT_LA_OR_EMIT(&out, la_t1, la_zero, la_zero);
        FT_FLAG2(FT_LA_OPCODE_X86SUB_H, la_t1, src);
#endif
        FT_LA_SUB_W_EMIT(&out, la_t2, la_zero, src);
        if (!ft_emit_store_rm16(&out, fields, pc, la_t2)) {
            return 0;
        }
        break;
    case FT_NEG_RM8:
        if (ft_rex_w(fields) || fields->modrm_reg != 3 ||
            !ft_emit_load_rm8(&out, fields, pc, &src)) {
            return 0;
        }
#ifdef QUICKTRANS_LATU
        FT_FLAG2(FT_LA_OPCODE_X86SUB_B, la_zero, src);
#else
        FT_LA_OR_EMIT(&out, la_t1, la_zero, la_zero);
        FT_FLAG2(FT_LA_OPCODE_X86SUB_B, la_t1, src);
#endif
        FT_LA_SUB_W_EMIT(&out, la_t2, la_zero, src);
        if (!ft_emit_store_rm8(&out, fields, pc, la_t2)) {
            return 0;
        }
        break;
    default:
        return 0;
    }

    return (out - code);
}

static int ft_emit_inc_dec_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int dst;
    bool is_inc;
    bool is_64;
    bool is_16;

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    if (option_aot && fields->atomic_no_barrier &&
        fields->prefix0 == dt_X86_PREFIX_LOCK && fields->modrm_mod != 3) {
        int width = fields->kind == FT_INC_RM8 || fields->kind == FT_DEC_RM8 ? 8 :
                    ft_rex_w(fields) ? 64 :
                    fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 16 : 32;
        return ft_emit_unary_memory(&out, fields, pc, width, fields->id) ?
               out - code : 0;
    }
#endif
    switch (fields->kind) {
    case FT_INC_RM32:
    case FT_DEC_RM32:
    case FT_INC_RM64:
    case FT_DEC_RM64:
    case FT_INC_RM16:
    case FT_DEC_RM16:
        is_inc = fields->kind == FT_INC_RM32 ||
                 fields->kind == FT_INC_RM64 ||
                 fields->kind == FT_INC_RM16;
        is_64 = fields->kind == FT_INC_RM64 ||
                fields->kind == FT_DEC_RM64;
        is_16 = fields->kind == FT_INC_RM16 ||
                fields->kind == FT_DEC_RM16;

        if (ft_rex_w(fields) != is_64 ||
            fields->modrm_reg != (is_inc ? 0 : 1)) {
            return 0;
        }
        if (fields->prefix0 == dt_X86_PREFIX_LOCK && !ft_is_serial_lock(fields)) {
            int addr;

            if (fields->modrm_mod == 3 ||
                !ft_emit_rmw_addr(&out, fields, pc, &addr, la_t4)) {
                return 0;
            }
            ft_preserve_cmpxchg_addr(&out, &addr);
            FT_LA_ADDI_D_EMIT(&out, la_t2, la_zero, is_inc ? 1 : -1);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
            FT_LA_OR_EMIT(&out, la_t4, addr, la_zero);
            ft_emit_lock_update(&out, fields, is_64 ? 64 : is_16 ? 16 : 32, FT_LOCK_ADD);
            FT_LA_OR_EMIT(&out, la_t1, la_t3, la_zero);
#else
            uint32_t atomic_op = is_64 ? FT_LA_OPCODE_AMADD_DB_D :
                                 is_16 ? FT_LA_OPCODE_AMADD_DB_H :
                                         FT_LA_OPCODE_AMADD_DB_W;
            ft_emit_atomic_op(&out, fields, atomic_op, la_t1, la_t2, addr);
#endif
            if (!fields->skip_flags) {
                ft_emit_raw(&out,
                            ft_gpr2(is_inc ?
                                    (is_64 ? FT_LA_OPCODE_X86INC_D :
                                     is_16 ? FT_LA_OPCODE_X86INC_H :
                                             FT_LA_OPCODE_X86INC_W) :
                                    (is_64 ? FT_LA_OPCODE_X86DEC_D :
                                     is_16 ? FT_LA_OPCODE_X86DEC_H :
                                             FT_LA_OPCODE_X86DEC_W),
                                    la_t1, la_zero));
            }
            break;
        }
#if defined(QUICKTRANS_LATU) != defined(CONFIG_SOFTMMU)
        if (fields->modrm_mod != 3) {
            if (!ft_emit_unary_memory(&out, fields, pc,
                                      is_64 ? 64 : is_16 ? 16 : 32,
                                      is_inc ? dt_X86_INS_INC : dt_X86_INS_DEC)) {
                return 0;
            }
            break;
        }
#endif
        if (!(is_64 ? ft_emit_load_rm64(&out, fields, pc, &dst) :
              is_16 ? ft_emit_load_rm16(&out, fields, pc, &dst) :
                      ft_emit_load_rm32(&out, fields, pc, &dst))) {
            return 0;
        }
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        if (fields->modrm_mod == 3 && !is_16) {
            /* INC/DEC preserve CF. skip_flags only drops their dead defs. */
            if (!fields->skip_flags) {
                ft_emit_raw(&out,
                            ft_gpr2(is_inc ? (is_64 ? FT_LA_OPCODE_X86INC_D :
                                                     FT_LA_OPCODE_X86INC_W) :
                                            (is_64 ? FT_LA_OPCODE_X86DEC_D :
                                                     FT_LA_OPCODE_X86DEC_W),
                                    dst, la_zero));
            }
            ft_emit_raw(&out,
                        ft_gpr3_imm12(is_64 ? FT_LA_OPCODE_ADDI_D :
                                              FT_LA_OPCODE_ADDI_W,
                                      dst, dst, is_inc ? 1 : -1));
            if (!is_64 && !ft_omit_gpr_zext32(fields)) {
                FT_LA_BSTRPICK_D_EMIT(&out, dst, dst, 31, 0);
            }
            break;
        }
#endif
#ifdef QUICKTRANS_LATU
        if (!fields->skip_flags)
#endif
        ft_emit_raw(&out,
                    ft_gpr2(is_inc ? (is_64 ? FT_LA_OPCODE_X86INC_D :
                                      is_16 ? FT_LA_OPCODE_X86INC_H :
                                              FT_LA_OPCODE_X86INC_W) :
                                     (is_64 ? FT_LA_OPCODE_X86DEC_D :
                                      is_16 ? FT_LA_OPCODE_X86DEC_H :
                                              FT_LA_OPCODE_X86DEC_W),
                            dst, la_zero));
        if (is_16) {
            FT_LA_ADDI_W_EMIT(&out, la_t2, dst, is_inc ? 1 : -1);
            if (!ft_emit_store_rm16(&out, fields, pc, la_t2)) {
                return 0;
            }
            break;
        }
        ft_emit_raw(&out,
                    ft_gpr3_imm12(is_64 ? FT_LA_OPCODE_ADDI_D :
                                          FT_LA_OPCODE_ADDI_W,
                                  dst, dst, is_inc ? 1 : -1));
        if (!(is_64 ? ft_emit_store_rm64(&out, fields, pc, dst) :
                      ft_emit_store_rm32(&out, fields, pc, dst, true))) {
            return 0;
        }
        break;
    case FT_INC_RM8:
    case FT_DEC_RM8:
        is_inc = fields->kind == FT_INC_RM8;

        if (ft_rex_w(fields) ||
            fields->modrm_reg != (is_inc ? 0 : 1)) {
            return 0;
        }
        if (fields->prefix0 == dt_X86_PREFIX_LOCK && !ft_is_serial_lock(fields)) {
            int addr;

            if (fields->modrm_mod == 3 ||
                !ft_emit_rmw_addr(&out, fields, pc, &addr, la_t4)) {
                return 0;
            }
            ft_preserve_cmpxchg_addr(&out, &addr);
            FT_LA_ADDI_D_EMIT(&out, la_t2, la_zero, is_inc ? 1 : -1);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
            FT_LA_OR_EMIT(&out, la_t4, addr, la_zero);
            ft_emit_lock_update(&out, fields, 8, FT_LOCK_ADD);
            FT_LA_OR_EMIT(&out, la_t1, la_t3, la_zero);
#else
            ft_emit_atomic_op(&out, fields, FT_LA_OPCODE_AMADD_DB_B,
                               la_t1, la_t2, addr);
#endif
            if (!fields->skip_flags) {
                ft_emit_raw(&out,
                            ft_gpr2(is_inc ? FT_LA_OPCODE_X86INC_B :
                                             FT_LA_OPCODE_X86DEC_B,
                                    la_t1, la_zero));
            }
            break;
        }
#if defined(QUICKTRANS_LATU) != defined(CONFIG_SOFTMMU)
        if (fields->modrm_mod != 3) {
            if (!ft_emit_unary_memory(&out, fields, pc, 8, is_inc ? dt_X86_INS_INC : dt_X86_INS_DEC)) {
                return 0;
            }
            break;
        }
#endif
        if (!ft_emit_load_rm8(&out, fields, pc, &dst)) {
            return 0;
        }
        ft_emit_raw(&out,
                    ft_gpr2(is_inc ? FT_LA_OPCODE_X86INC_B :
                                     FT_LA_OPCODE_X86DEC_B,
                            dst, la_zero));
        FT_LA_ADDI_W_EMIT(&out, la_t2, dst, is_inc ? 1 : -1);
        if (!ft_emit_store_rm8(&out, fields, pc, la_t2)) {
            return 0;
        }
        break;
    default:
        return 0;
    }

    return (out - code);
}

static int ft_emit_load_far_pointer_template(const FastTemplateFields *fields,
                                             TranslationBlock *tb,
                                             target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int addr;
    int dst = ft_modrm_reg_index(fields);
    int width = fields->alu_width;
    int seg = fields->kind == FT_LDS ? ds_index : es_index;

    (void)tb;
    if (dst < 0 || dst >= GPR_NUM || fields->modrm_mod == 3 ||
        !ft_emit_rip_or_mem_addr(&out, fields, pc, &addr)) {
        return 0;
    }
    int off = ft_mem_access_offset(fields, addr);
    if (width == 16) {
        FT_LA_LD_HU_EMIT(&out, la_t0, addr, off);
        FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_t0, 15, 0);
    } else {
        FT_LA_LD_WU_EMIT(&out, ft_gpr(dst), addr, off);
    }
    ft_emit_helper_prologue(&out);
    if (!ft_emit_rip_or_mem_addr(&out, fields, pc, &addr)) {
        return 0;
    }
    off = ft_mem_access_offset(fields, addr);
    ft_emit_cpu_env_ptr(&out, la_a0);
    FT_LA_ADDI_D_EMIT(&out, la_a1, la_zero, seg);
    FT_LA_LD_HU_EMIT(&out, la_a2, addr, off + width / 8);
    ft_emit_host_call(&out, (void *)helper_load_seg, 1u << 0);
    ft_emit_helper_epilogue(&out);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    if (ft_lats_code16(tb)) {
        return out - code;
    }
#endif
    ft_emit_li64(&out, la_t0, pc + fields->size);
    return ft_emit_helper_indirect_exit(&out, tb, code, la_t0, false);
}
