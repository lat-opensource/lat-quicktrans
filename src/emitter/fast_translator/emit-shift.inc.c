/*
 * SPDX-FileCopyrightText: 2026 LATX Project Authors
 *
 * SPDX-License-Identifier: MIT
 */

static int ft_shift_width(const FastTemplateFields *fields)
{
    if (fields->opcode0 == 0xc0 || fields->opcode0 == 0xd0 ||
        fields->opcode0 == 0xd2) {
        return 8;
    }
    if (ft_rex_w(fields)) {
        return 64;
    }
    return fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 16 : 32;
}

static uint32_t ft_rcl_rcr_x86_op(bool is_rcl, int width)
{
    if (is_rcl) {
        switch (width) {
        case 8:
            return FT_LA_OPCODE_X86RCL_B;
        case 16:
            return FT_LA_OPCODE_X86RCL_H;
        case 32:
            return FT_LA_OPCODE_X86RCL_W;
        case 64:
            return FT_LA_OPCODE_X86RCL_D;
        default:
            return 0;
        }
    }

    switch (width) {
    case 8:
        return FT_LA_OPCODE_X86RCR_B;
    case 16:
        return FT_LA_OPCODE_X86RCR_H;
    case 32:
        return FT_LA_OPCODE_X86RCR_W;
    case 64:
        return FT_LA_OPCODE_X86RCR_D;
    default:
        return 0;
    }
}

static void ft_emit_store_shift_reg(uint32_t **out, int dst, int value,
                                    int width, bool high8)
{
    if (width == 8) {
        if (high8) {
            FT_LA_BSTRINS_D_EMIT(out, ft_gpr(dst), value, 15, 8);
        } else {
            FT_LA_BSTRINS_D_EMIT(out, ft_gpr(dst), value, 7, 0);
        }
    } else if (width == 16) {
        FT_LA_BSTRINS_D_EMIT(out, ft_gpr(dst), value, 15, 0);
    } else if (width == 32) {
        FT_LA_BSTRPICK_D_EMIT(out, ft_gpr(dst), value, 31, 0);
    } else {
        FT_LA_OR_EMIT(out, ft_gpr(dst), value, la_zero);
    }
}

static void ft_emit_shift_imm_flags(uint32_t **out,
                                    const FastTemplateFields *fields,
                                    uint32_t imm_op, uint32_t reg_op,
                                    int src, int width, int count)
{
    if (fields->skip_flags) {
        return;
    }

    if ((width == 8 && count >= 8) || (width == 16 && count >= 16)) {
        /* x86SLLI/SLRI/SRAI B/H cannot encode this count. */
        FT_LA_ADDI_D_EMIT(out, la_t1, la_zero, count);
        ft_emit_raw(out, ft_gpr2(reg_op, src, la_t1));
    } else {
        ft_emit_raw(out, ft_gpr1_imm(imm_op, src, count));
    }
}

#ifdef QUICKTRANS_LATU
static __attribute__((noinline)) void ft_emit_narrow_carry_rotate_imm(uint32_t **out, bool left,
                                            int width, int count)
{
    int carry_bit = left ? count - 1 : width - count;

    if (left) {
        FT_LA_SLLI_D_EMIT(out, la_t0, la_t2, count);
    } else {
        FT_LA_SRLI_D_EMIT(out, la_t0, la_t2, count);
    }
    FT_LA_BSTRINS_D_EMIT(out, la_t0, la_t1, carry_bit, carry_bit);

    if (count > 1) {
        int wrap = width + 1 - count;
        if (left) {
            FT_LA_SRLI_D_EMIT(out, la_t4, la_t2, wrap);
        } else {
            FT_LA_SLLI_D_EMIT(out, la_t4, la_t2, wrap);
        }
        FT_LA_OR_EMIT(out, la_t0, la_t0, la_t4);
    }
}
#endif

#if defined(FT_HAS_USER_RIP_LOAD) && !defined(QUICKTRANS_LATU_I386)
static __attribute__((noinline)) int
ft_emit_carry_rotate_mem64_one(const FastTemplateFields *fields,
                               target_ulong pc, uint32_t *code, bool is_rcl)
{
    uint32_t *out = code;
    int addr;
    int offset;

    if (ft_rip_relative_mem(fields)) {
        target_ulong target = pc + fields->size + fields->disp;

        if (target & 7) {
#if defined(HWCAP_LOONGARCH_UAL)
            if ((target & ~TARGET_PAGE_MASK) > TARGET_PAGE_SIZE - 8 ||
                !(qemu_getauxval(AT_HWCAP) & HWCAP_LOONGARCH_UAL)) {
                return 0;
            }
#else
            return 0;
#endif
        }
        addr = la_t0;
        offset = ft_simm12_field(target);
        if (!ft_emit_guest_addr(&out, addr, target - offset)) {
            return 0;
        }
    } else {
        if (!ft_emit_mem_addr(&out, fields, &addr)) {
            return 0;
        }
        offset = ft_mem_access_offset(fields, addr);
    }

    /* Address formation uses t0/t1. Keep the address through the write
     * and preserve the input and guest flags until the store succeeds. */
    FT_LA_LD_D_EMIT(&out, la_a0, addr, offset);
    FT_LA_X86MFFLAG_EMIT(&out, la_a1, CF_USEDEF_BIT);
    FT_LA_ANDI_EMIT(&out, la_a1, la_a1, 1);
    if (is_rcl) {
        FT_LA_ALSL_D_EMIT(&out, la_t2, la_a0, la_a1, 0);
    } else {
        FT_LA_SRLI_D_EMIT(&out, la_t2, la_a0, 1);
        FT_LA_BSTRINS_D_EMIT(&out, la_t2, la_a1, 63, 63);
    }
    FT_LA_ST_D_EMIT(&out, la_t2, addr, offset);
    if (!fields->skip_flags) {
        FT_LA_ORI_EMIT(&out, la_a1, la_zero, 1);
        FT_FLAG2(is_rcl ? FT_LA_OPCODE_X86RCL_D : FT_LA_OPCODE_X86RCR_D,
                 la_a0, la_a1);
    }
    return out - code;
}
#endif

static int ft_emit_rcl_rcr_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int ext = (fields->modrm >> 3) & 7;
    bool is_rcl = ext == 2;
    bool is_cl = fields->kind == FT_SHIFT_RM_CL;
    int width = ft_shift_width(fields);
    int mask = width == 64 ? 63 : 31;
    int ring = width + 1;
    int dst = -1;
    int src;
    int result = la_t0;
    int count_reg = la_t3;
    int constant_count = 0;
    uint32_t *count_zero_branch = NULL;
    uint32_t x86_op = ft_rcl_rcr_x86_op(is_rcl, width);
    bool high8 = false;
    bool is_mem = fields->modrm_mod != 3;
    bool loaded_zero_extended = false;
#if defined(FT_HAS_USER_RIP_LOAD) && !defined(QUICKTRANS_LATU_I386)
    uint32_t direct_store = 0;
    int base;
#endif

    if ((ext != 2 && ext != 3) || !x86_op) {
        return 0;
    }

#if defined(FT_HAS_USER_RIP_LOAD) && !defined(QUICKTRANS_LATU_I386)
    if (is_mem && width == 64 && fields->kind == FT_SHIFT_RM_ONE &&
        !fields->prefix0 && tb && (tb->flags & HF_CS64_MASK)) {
        int emitted = ft_emit_carry_rotate_mem64_one(fields, pc, code, is_rcl);

        if (emitted) {
            return emitted;
        }
    }
#endif

#if defined(FT_HAS_USER_RIP_LOAD) && !defined(QUICKTRANS_LATU_I386)
    if (is_mem && is_cl && is_rcl && (width == 8 || width == 64) &&
        tb && (tb->flags & HF_CS64_MASK) && !fields->addr32 &&
        fields->segment < 0 && ft_fits_simm12(fields->disp) &&
        ft_base_from_modrm_sib(fields, &base)) {
        /* Keep the encoded write for this same unmodified base register. */
        int addr = ft_gpr(base);
        if (width == 8) {
            src = la_t2;
            FT_LA_LD_BU_EMIT(&out, src, addr, fields->disp);
            loaded_zero_extended = true;
        } else {
            src = la_t0;
            FT_LA_LD_D_EMIT(&out, src, addr, fields->disp);
        }
        direct_store = ft_gpr3_imm12(width == 8 ? FT_LA_OPCODE_ST_B :
                                    FT_LA_OPCODE_ST_D, result, addr, fields->disp);
    } else
#endif
    if (is_mem) {
        switch (width) {
        case 8:
            if (!ft_emit_load_rm8(&out, fields, pc, &src)) {
                return 0;
            }
            break;
        case 16:
            if (!ft_emit_load_rm16(&out, fields, pc, &src)) {
                return 0;
            }
            break;
        case 32:
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
            /* The carry ring uses the zero-extended value even at width 32. */
            loaded_zero_extended = true;
            src = la_t2;
            if (!ft_emit_load_rm32_zext(&out, fields, pc, src)) {
                return 0;
            }
#else
            if (!ft_emit_load_rm32(&out, fields, pc, &src)) {
                return 0;
            }
#endif
            break;
        case 64:
            if (!ft_emit_load_rm64(&out, fields, pc, &src)) {
                return 0;
            }
            break;
        default:
            return 0;
        }
    } else {
        dst = ft_modrm_rm_index(fields);
        if (width == 8 && ft_modrm_rm_is_high8(fields)) {
            dst = ft_modrm_rm_high8_base_index(fields);
            high8 = true;
        }
        if (dst < 0 || dst >= GPR_NUM) {
            return 0;
        }

        src = ft_gpr(dst);
        if (width == 8 && high8) {
            FT_LA_SRLI_D_EMIT(&out, la_t0, ft_gpr(dst), 8);
            src = la_t0;
        }
    }

    if (is_cl) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (is_mem || width >= 32) {
            FT_LA_ANDI_EMIT(&out, count_reg, ft_gpr(rcx_index), mask);
        } else
#endif
        {
            FT_LA_BSTRPICK_D_EMIT(&out, count_reg, ft_gpr(rcx_index), 7, 0);
            FT_LA_ANDI_EMIT(&out, count_reg, count_reg, mask);
        }
        if (width < 32) {
            FT_LA_ORI_EMIT(&out, la_t4, la_zero, ring);
            FT_LA_MOD_DU_EMIT(&out, count_reg, count_reg, la_t4);
        }
        if (!is_mem && width == 32 && !ft_omit_gpr_zext32(fields)) {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
        }
        count_zero_branch = out;
        FT_LA_BEQ_EMIT(&out, count_reg, la_zero, 0);
    } else {
        constant_count = fields->kind == FT_SHIFT_RM_ONE ? 1 :
                    fields->imm & mask;

        if (width < 32) {
            constant_count %= ring;
        }
        if (constant_count == 0) {
            /* A zero-count r32 rotate still zero-extends its register write. */
            if (!is_mem && width == 32 && !ft_omit_gpr_zext32(fields)) {
                FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst),
                                      31, 0);
            }
            FT_LA_OR_EMIT(&out, la_zero, la_zero, la_zero);
            return (out - code);
        }
        FT_LA_ORI_EMIT(&out, count_reg, la_zero, constant_count);
    }

    if (width == 64) {
        FT_LA_OR_EMIT(&out, la_t2, src, la_zero);
    } else if (!loaded_zero_extended) {
        FT_LA_BSTRPICK_D_EMIT(&out, la_t2, src, width - 1, 0);
    }
    FT_LA_X86MFFLAG_EMIT(&out, la_t1, CF_USEDEF_BIT);
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU_I386)
    /* Reading CF alone returns its single bit. */
    if (!is_cl || width != 64)
#endif
    {
        FT_LA_ANDI_EMIT(&out, la_t1, la_t1, 1);
    }
#if defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
    if (!is_mem)
#endif
        FT_FLAG2(x86_op, src, count_reg);

#ifdef QUICKTRANS_LATU
    if (width < 64 && !is_cl) {
        ft_emit_narrow_carry_rotate_imm(&out, is_rcl, width, constant_count);
    } else
#endif
    if (width == 64 && !is_cl) {
        int count = fields->kind == FT_SHIFT_RM_ONE ? 1 : fields->imm & 63;
        bool direct_one = false;
#if defined(QUICKTRANS_LATU) && !defined(QUICKTRANS_LATU_I386)
        direct_one = count == 1;
#endif
        /* A one-bit rotation inserts the old carry in the vacated bit. */
        if (direct_one && is_rcl) {
            FT_LA_ALSL_D_EMIT(&out, result, la_t2, la_t1, 0);
        } else if (direct_one && !is_mem) {
            FT_LA_SRLI_D_EMIT(&out, result, la_t2, 1);
            FT_LA_BSTRINS_D_EMIT(&out, result, la_t1, 63, 63);
        } else if (is_rcl) {
            FT_LA_SLLI_D_EMIT(&out, result, la_t2, count);
            FT_LA_SLLI_D_EMIT(&out, la_t1, la_t1, count - 1);
            FT_LA_OR_EMIT(&out, result, result, la_t1);
            if (count != 1) {
                FT_LA_SRLI_D_EMIT(&out, la_t4, la_t2, 65 - count);
                FT_LA_OR_EMIT(&out, result, result, la_t4);
            }
        } else {
            FT_LA_SRLI_D_EMIT(&out, result, la_t2, count);
            FT_LA_SLLI_D_EMIT(&out, la_t1, la_t1, 64 - count);
            FT_LA_OR_EMIT(&out, result, result, la_t1);
            if (count != 1) {
                FT_LA_SLLI_D_EMIT(&out, la_t4, la_t2, 65 - count);
                FT_LA_OR_EMIT(&out, result, result, la_t4);
            }
        }
    } else if (width == 64) {
        if (is_rcl) {
            FT_LA_SLL_D_EMIT(&out, result, la_t2, count_reg);
            FT_LA_ADDI_D_EMIT(&out, la_t4, count_reg, -1);
            FT_LA_SLL_D_EMIT(&out, la_t1, la_t1, la_t4);
            FT_LA_OR_EMIT(&out, result, result, la_t1);
            FT_LA_BEQ_EMIT(&out, la_t4, la_zero, 4);
            FT_LA_ORI_EMIT(&out, la_t4, la_zero, 65);
            FT_LA_SUB_D_EMIT(&out, la_t4, la_t4, count_reg);
            FT_LA_SRL_D_EMIT(&out, la_t4, la_t2, la_t4);
            FT_LA_OR_EMIT(&out, result, result, la_t4);
        } else {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU) && \
    !defined(QUICKTRANS_LATU_I386)
            /* Variable shifts use six count bits. For a nonzero rotate,
             * -count and 1-count encode 64-count and 65-count. */
            FT_LA_SRL_D_EMIT(&out, result, la_t2, count_reg);
            FT_LA_SUB_D_EMIT(&out, la_t4, la_zero, count_reg);
            FT_LA_SLL_D_EMIT(&out, la_t1, la_t1, la_t4);
            FT_LA_OR_EMIT(&out, result, result, la_t1);
            FT_LA_ADDI_D_EMIT(&out, la_t4, la_t4, 1);
            FT_LA_BEQ_EMIT(&out, la_t4, la_zero, 3);
            FT_LA_SLL_D_EMIT(&out, la_t4, la_t2, la_t4);
            FT_LA_OR_EMIT(&out, result, result, la_t4);
#else
            FT_LA_SRL_D_EMIT(&out, result, la_t2, count_reg);
            FT_LA_ORI_EMIT(&out, la_t4, la_zero, 64);
            FT_LA_SUB_D_EMIT(&out, la_t4, la_t4, count_reg);
            FT_LA_SLL_D_EMIT(&out, la_t1, la_t1, la_t4);
            FT_LA_OR_EMIT(&out, result, result, la_t1);
            FT_LA_ADDI_D_EMIT(&out, la_t4, count_reg, -1);
            FT_LA_BEQ_EMIT(&out, la_t4, la_zero, 4);
            FT_LA_ORI_EMIT(&out, la_t4, la_zero, 65);
            FT_LA_SUB_D_EMIT(&out, la_t4, la_t4, count_reg);
            FT_LA_SLL_D_EMIT(&out, la_t4, la_t2, la_t4);
            FT_LA_OR_EMIT(&out, result, result, la_t4);
#endif
        }
    } else {
        FT_LA_SLLI_D_EMIT(&out, la_t1, la_t1, width);
        FT_LA_OR_EMIT(&out, la_t2, la_t2, la_t1);
        FT_LA_ORI_EMIT(&out, la_t4, la_zero, ring);
        FT_LA_SUB_D_EMIT(&out, la_t4, la_t4, count_reg);
        if (is_rcl) {
            FT_LA_SLL_D_EMIT(&out, result, la_t2, count_reg);
            FT_LA_SRL_D_EMIT(&out, la_t4, la_t2, la_t4);
        } else {
            FT_LA_SRL_D_EMIT(&out, result, la_t2, count_reg);
            FT_LA_SLL_D_EMIT(&out, la_t4, la_t2, la_t4);
        }
        FT_LA_OR_EMIT(&out, result, result, la_t4);
    }

    if (is_mem) {
#if defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
        /* Address formation may overwrite t0..t4. Keep the original value
         * and count until the store succeeds, leaving fault-time CF intact. */
        if (!fields->skip_flags) {
            FT_LA_OR_EMIT(&out, la_a0, la_t2, la_zero);
            FT_LA_OR_EMIT(&out, la_a1, count_reg, la_zero);
        }
#endif
#if defined(FT_HAS_USER_RIP_LOAD) && !defined(QUICKTRANS_LATU_I386)
        if (direct_store) {
            ft_emit_raw(&out, direct_store);
        } else
#endif
        switch (width) {
        case 8:
            if (!ft_emit_store_rm8(&out, fields, pc, result)) {
                return 0;
            }
            break;
        case 16:
            if (!ft_emit_store_rm16(&out, fields, pc, result)) {
                return 0;
            }
            break;
        case 32:
            if (!ft_emit_store_rm32(&out, fields, pc, result, false)) {
                return 0;
            }
            break;
        case 64:
            if (!ft_emit_store_rm64(&out, fields, pc, result)) {
                return 0;
            }
            break;
        default:
            return 0;
        }
#if defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
        FT_FLAG2(x86_op, la_a0, la_a1);
#endif
    } else {
        ft_emit_store_shift_reg(&out, dst, result, width, high8);
    }
    if (count_zero_branch) {
        *count_zero_branch = FT_LA_BEQ(count_reg, la_zero,
                                       out - count_zero_branch);
    }
    return (out - code);
}

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
static int ft_emit_zero_shift_mem(const FastTemplateFields *fields,
                                  target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    unsigned width = fields->opcode0 == 0xc0 || fields->opcode0 == 0xd0 ? 1 :
                     ft_rex_w(fields) ? 8 :
                     fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 2 : 4;
    int addr, offset, value;

    /* Keep the existing split accesses for odd RIP-relative operands. */
    if (ft_rip_relative_mem(fields) &&
        ((pc + fields->size + fields->disp) & (width - 1))) {
        bool emitted;

        switch (width) {
        case 2:
            emitted = ft_emit_load_rm16(&out, fields, pc, &value) &&
                      ft_emit_store_rm16(&out, fields, pc, value);
            break;
        case 4:
            emitted = ft_emit_load_rm32(&out, fields, pc, &value) &&
                      ft_emit_store_rm32(&out, fields, pc, value, false);
            break;
        default:
            emitted = ft_emit_load_rm64(&out, fields, pc, &value) &&
                      ft_emit_store_rm64(&out, fields, pc, value);
        }
        return emitted ? out - code : 0;
    }

    if (!ft_emit_rip_or_mem_addr(&out, fields, pc, &addr)) {
        return 0;
    }
    offset = ft_mem_access_offset(fields, addr);
    value = ft_store_scratch_reg(la_zero, addr);
    switch (width) {
    case 1:
        FT_LA_LD_B_EMIT(&out, value, addr, offset);
        FT_LA_ST_B_EMIT(&out, value, addr, offset);
        break;
    case 2:
        FT_LA_LD_H_EMIT(&out, value, addr, offset);
        FT_LA_ST_H_EMIT(&out, value, addr, offset);
        break;
    case 4:
        FT_LA_LD_W_EMIT(&out, value, addr, offset);
        FT_LA_ST_W_EMIT(&out, value, addr, offset);
        break;
    case 8:
        FT_LA_LD_D_EMIT(&out, value, addr, offset);
        FT_LA_ST_D_EMIT(&out, value, addr, offset);
        break;
    }
    return out - code;
}
#endif

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
/* Keep both the original operand and the old flags live until the store
 * succeeds. A halfword shift is one read-modify-write, even at a page end. */
static int ft_emit_lats_narrow_right_mem(const FastTemplateFields *fields,
                                         target_ulong pc, uint32_t *code,
                                         int width, bool arithmetic,
                                         bool variable, int count)
{
    uint32_t *out = code;
    int addr;
    if (!ft_emit_rip_or_mem_addr(&out, fields, pc, &addr)) {
        return 0;
    }
    int offset = ft_mem_access_offset(fields, addr);
    uint32_t load = width == 8 ?
        (arithmetic ? FT_LA_OPCODE_LD_B : FT_LA_OPCODE_LD_BU) :
        (arithmetic ? FT_LA_OPCODE_LD_H : FT_LA_OPCODE_LD_HU);
    ft_emit_raw(&out, ft_gpr3_imm12(load, la_a0, addr, offset));

    int value = la_a0;
    if (variable) {
        FT_LA_ANDI_EMIT(&out, la_a2, ft_gpr(rcx_index), 31);
        ft_emit_raw(&out, ft_gpr3(arithmetic ? FT_LA_OPCODE_SRA_W :
                                             FT_LA_OPCODE_SRL_W,
                                  la_a1, la_a0, la_a2));
        value = la_a1;
    } else if (count) {
        ft_emit_raw(&out, ft_gpr3_imm12(arithmetic ? FT_LA_OPCODE_SRAI_W :
                                                   FT_LA_OPCODE_SRLI_W,
                                        la_a1, la_a0, count));
        value = la_a1;
    }
    ft_emit_raw(&out, ft_gpr3_imm12(width == 8 ? FT_LA_OPCODE_ST_B :
                                                FT_LA_OPCODE_ST_H,
                                   value, addr, offset));
    if (!fields->skip_flags && (variable || count)) {
        uint32_t reg_op = arithmetic ?
            (width == 8 ? FT_LA_OPCODE_X86SRA_B : FT_LA_OPCODE_X86SRA_H) :
            (width == 8 ? FT_LA_OPCODE_X86SRL_B : FT_LA_OPCODE_X86SRL_H);
        if (variable || count >= width) {
            if (!variable) {
                FT_LA_ADDI_D_EMIT(&out, la_a2, la_zero, count);
            }
            ft_emit_raw(&out, ft_gpr2(reg_op, la_a0, la_a2));
        } else {
            uint32_t imm_op = arithmetic ?
                (width == 8 ? FT_LA_OPCODE_X86SRAI_B : FT_LA_OPCODE_X86SRAI_H) :
                (width == 8 ? FT_LA_OPCODE_X86SRLI_B : FT_LA_OPCODE_X86SRLI_H);
            ft_emit_raw(&out, ft_gpr1_imm(imm_op, la_a0, count));
        }
    }
    return out - code;
}
#endif

static int ft_emit_shift_imm_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int dst;
    int ext = (fields->modrm >> 3) & 7;
    int count_mask = ft_rex_w(fields) ? 63 : 31;
    int count = fields->kind == FT_SHIFT_RM_ONE ? 1 :
                fields->imm & count_mask;

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    bool byte_operand = fields->opcode0 == 0xc0 || fields->opcode0 == 0xd0;
    if (fields->modrm_mod != 3 && (ext == 5 || ext == 7) &&
        (byte_operand || (!ft_rex_w(fields) && fields->prefix2 == dt_X86_PREFIX_OPSIZE))) {
        return ft_emit_lats_narrow_right_mem(fields, pc, code, byte_operand ? 8 : 16,
                                             ext == 7, false, count & 31);
    }
#endif
    if (ext == 2 || ext == 3) {
        return ft_emit_rcl_rcr_template(fields, tb, pc, code);
    }
    if (ext == 6) {
        ext = 4;
    }

    /* A zero-count r32 write still clears the destination's upper half. */
    if (count == 0) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (fields->modrm_mod != 3 && (ext == 4 || ext == 5 || ext == 7)) {
            return ft_emit_zero_shift_mem(fields, pc, code);
        }
#endif
        bool is_r32 = fields->opcode0 != 0xc0 &&
                      fields->opcode0 != 0xd0 &&
                      !ft_rex_w(fields) &&
                      fields->prefix2 != dt_X86_PREFIX_OPSIZE;

        if (fields->modrm_mod == 3 && is_r32) {
            dst = ft_modrm_rm_index(fields);
            if (dst >= GPR_NUM) {
                return 0;
            }
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
        } else {
            FT_LA_ORI_EMIT(&out, la_zero, la_zero, 0);
        }
        return (out - code);
    }

    if (fields->modrm_mod != 3) {
        int width = (fields->opcode0 == 0xc0 ||
                     fields->opcode0 == 0xd0) ? 8 :
                    ft_rex_w(fields) ? 64 :
                    fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 16 : 32;
        int src;
        int result = la_t2;
        uint32_t x86_op;
        uint32_t x86_reg_op = 0;
        uint32_t data_op;

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
#ifdef TARGET_X86_64
        if (ext == 5 && width == 8 && ft_rip_relative_mem(fields)) {
            target_ulong address = pc + fields->size + fields->disp;
            int offset = ft_simm12_field(address);

            if (!ft_emit_guest_addr(&out, la_t0, address - offset)) {
                return 0;
            }
            FT_LA_LD_BU_EMIT(&out, result, la_t0, offset);
            ft_emit_shift_imm_flags(&out, fields, FT_LA_OPCODE_X86SRLI_B,
                                    FT_LA_OPCODE_X86SRL_B, result, width, count);
            FT_LA_SRLI_W_EMIT(&out, result, result, count);
            FT_LA_ST_B_EMIT(&out, result, la_t0, offset);
            return out - code;
        }
#endif
        if (ext == 5 && width < 32) {
            if (width == 16) {
                if (!ft_emit_load_rm16_zext(&out, fields, pc, result)) {
                    return 0;
                }
            } else {
                int addr;
                if (!ft_emit_rip_or_mem_addr(&out, fields, pc, &addr)) {
                    return 0;
                }
                FT_LA_LD_BU_EMIT(&out, result, addr,
                                ft_mem_access_offset(fields, addr));
            }
            src = result;
        } else
#endif
        switch (width) {
        case 8:
            if (!ft_emit_load_rm8(&out, fields, pc, &src)) {
                return 0;
            }
            break;
        case 16:
            if (!ft_emit_load_rm16(&out, fields, pc, &src)) {
                return 0;
            }
            break;
        case 32:
            if (!ft_emit_load_rm32(&out, fields, pc, &src)) {
                return 0;
            }
            break;
        case 64:
            if (!ft_emit_load_rm64(&out, fields, pc, &src)) {
                return 0;
            }
            break;
        default:
            return 0;
        }
        int rotate_count = 0;

        if (width < 32 && ext == 5) {
#if !defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
            FT_LA_BSTRPICK_D_EMIT(&out, result, src, width - 1, 0);
            src = result;
#endif
        } else if (width == 8 && ext == 7) {
#if !defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
            FT_LA_EXT_W_B_EMIT(&out, result, src);
            src = result;
#endif
        } else if (width == 16 && ext == 7) {
#if !defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
            FT_LA_EXT_W_H_EMIT(&out, result, src);
            src = result;
#endif
        }
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (!fields->skip_flags) {
            FT_LA_OR_EMIT(&out, la_a0, src, la_zero);
        }
#endif
        switch (ext) {
        case 0:
        case 1:
        {
            rotate_count = count;

            if (width < 64) {
                rotate_count %= width;
            }
            switch (width) {
            case 8:
                x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTLI_B :
                                    FT_LA_OPCODE_X86ROTRI_B;
                data_op = FT_LA_OPCODE_ROTRI_B;
                break;
            case 16:
                x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTLI_H :
                                    FT_LA_OPCODE_X86ROTRI_H;
                data_op = FT_LA_OPCODE_ROTRI_H;
                break;
            case 32:
                x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTLI_W :
                                    FT_LA_OPCODE_X86ROTRI_W;
                data_op = FT_LA_OPCODE_ROTRI_W;
                break;
            case 64:
                x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTLI_D :
                                    FT_LA_OPCODE_X86ROTRI_D;
                data_op = FT_LA_OPCODE_ROTRI_D;
                break;
            default:
                return 0;
            }
#if !(defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU))
            FT_FLAG1I(x86_op, src, rotate_count);
#endif
            ft_emit_raw(&out,
                        ft_gpr3_imm12(data_op, result, src,
                                      ext == 0 ? width - rotate_count :
                                                 rotate_count));
            break;
        }
        case 4:
            x86_op = width == 64 ? FT_LA_OPCODE_X86SLLI_D :
                     width == 32 ? FT_LA_OPCODE_X86SLLI_W :
                     width == 16 ? FT_LA_OPCODE_X86SLLI_H :
                                   FT_LA_OPCODE_X86SLLI_B;
            x86_reg_op = width == 64 ? FT_LA_OPCODE_X86SLL_D :
                         width == 32 ? FT_LA_OPCODE_X86SLL_W :
                         width == 16 ? FT_LA_OPCODE_X86SLL_H :
                                       FT_LA_OPCODE_X86SLL_B;
            data_op = width == 64 ? FT_LA_OPCODE_SLLI_D :
                                    FT_LA_OPCODE_SLLI_W;
#if !(defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU))
            ft_emit_shift_imm_flags(&out, fields, x86_op, x86_reg_op,
                                    src, width, count);
#endif
            ft_emit_raw(&out, ft_gpr3_imm12(data_op, result, src, count));
            break;
        case 5:
            x86_op = width == 64 ? FT_LA_OPCODE_X86SRLI_D :
                     width == 32 ? FT_LA_OPCODE_X86SRLI_W :
                     width == 16 ? FT_LA_OPCODE_X86SRLI_H :
                                   FT_LA_OPCODE_X86SRLI_B;
            x86_reg_op = width == 64 ? FT_LA_OPCODE_X86SRL_D :
                         width == 32 ? FT_LA_OPCODE_X86SRL_W :
                         width == 16 ? FT_LA_OPCODE_X86SRL_H :
                                       FT_LA_OPCODE_X86SRL_B;
            data_op = width == 64 ? FT_LA_OPCODE_SRLI_D :
                                    FT_LA_OPCODE_SRLI_W;
#if !(defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU))
            ft_emit_shift_imm_flags(&out, fields, x86_op, x86_reg_op,
                                    src, width, count);
#endif
            ft_emit_raw(&out, ft_gpr3_imm12(data_op, result, src, count));
            break;
        case 7:
            x86_op = width == 64 ? FT_LA_OPCODE_X86SRAI_D :
                     width == 32 ? FT_LA_OPCODE_X86SRAI_W :
                     width == 16 ? FT_LA_OPCODE_X86SRAI_H :
                                   FT_LA_OPCODE_X86SRAI_B;
            x86_reg_op = width == 64 ? FT_LA_OPCODE_X86SRA_D :
                         width == 32 ? FT_LA_OPCODE_X86SRA_W :
                         width == 16 ? FT_LA_OPCODE_X86SRA_H :
                                       FT_LA_OPCODE_X86SRA_B;
            data_op = width == 64 ? FT_LA_OPCODE_SRAI_D :
                                    FT_LA_OPCODE_SRAI_W;
#if !(defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU))
            ft_emit_shift_imm_flags(&out, fields, x86_op, x86_reg_op,
                                    src, width, count);
#endif
            ft_emit_raw(&out, ft_gpr3_imm12(data_op, result, src, count));
            break;
        default:
            return 0;
        }
        switch (width) {
        case 8:
            if (!ft_emit_store_rm8(&out, fields, pc, result)) {
                return 0;
            }
            break;
        case 16:
            if (!ft_emit_store_rm16(&out, fields, pc, result)) {
                return 0;
            }
            break;
        case 32:
            if (!ft_emit_store_rm32(&out, fields, pc, result, false)) {
                return 0;
            }
            break;
        case 64:
            if (!ft_emit_store_rm64(&out, fields, pc, result)) {
                return 0;
            }
            break;
        default:
            return 0;
        }
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (ext <= 1) {
            FT_FLAG1I(x86_op, la_a0, rotate_count);
        } else {
            ft_emit_shift_imm_flags(&out, fields, x86_op, x86_reg_op,
                                    la_a0, width, count);
        }
#endif
        return (out - code);
    }

    if ((ext != 0 && ext != 1 && ext != 4 && ext != 5 && ext != 7) ||
        fields->modrm_mod != 3) {
        return 0;
    }
    dst = ft_modrm_rm_index(fields);
    if (dst >= GPR_NUM) {
        return 0;
    }
    if (ext == 0 || ext == 1) {
        int width = (fields->opcode0 == 0xc0 ||
                     fields->opcode0 == 0xd0) ? 8 :
                    ft_rex_w(fields) ? 64 :
                    fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 16 : 32;
        int rotate_count = count;
        int src = ft_gpr(dst);
        int result = ft_gpr(dst);
        uint32_t x86_op;
        uint32_t rot_op;

        if (width < 64) {
            rotate_count %= width;
        }
        if (width == 8 && ft_modrm_rm_is_high8(fields)) {
            dst = ft_modrm_rm_high8_base_index(fields);
            if (dst >= GPR_NUM) {
                return 0;
            }
            FT_LA_SRLI_D_EMIT(&out, la_t0, ft_gpr(dst), 8);
            src = la_t0;
            result = la_t0;
        } else if (width < 32) {
            result = la_t0;
        }
        switch (width) {
        case 8:
            x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTLI_B :
                                FT_LA_OPCODE_X86ROTRI_B;
            rot_op = FT_LA_OPCODE_ROTRI_B;
            break;
        case 16:
            x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTLI_H :
                                FT_LA_OPCODE_X86ROTRI_H;
            rot_op = FT_LA_OPCODE_ROTRI_H;
            break;
        case 32:
            x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTLI_W :
                                FT_LA_OPCODE_X86ROTRI_W;
            rot_op = FT_LA_OPCODE_ROTRI_W;
            break;
        case 64:
            x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTLI_D :
                                FT_LA_OPCODE_X86ROTRI_D;
            rot_op = FT_LA_OPCODE_ROTRI_D;
            break;
        default:
            return 0;
        }
        FT_FLAG1I(x86_op, src, rotate_count);
        ft_emit_raw(&out,
                    ft_gpr3_imm12(rot_op, result, src,
                                  ext == 0 ? width - rotate_count :
                                             rotate_count));
        if (width == 8) {
            if (ft_modrm_rm_is_high8(fields)) {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 15, 8);
            } else {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 7, 0);
            }
        } else if (width == 16) {
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 15, 0);
        } else if (width == 32 && !ft_omit_gpr_zext32(fields)) {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
        }
        return (out - code);
    }

    {
        int width = (fields->opcode0 == 0xc0 ||
                     fields->opcode0 == 0xd0) ? 8 :
                    ft_rex_w(fields) ? 64 :
                    fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 16 : 32;
        int src = ft_gpr(dst);
        int result = ft_gpr(dst);
        uint32_t x86_op;
        uint32_t x86_reg_op;
        uint32_t data_op;

        if (width == 8 && ft_modrm_rm_is_high8(fields)) {
            dst = ft_modrm_rm_high8_base_index(fields);
            if (dst >= GPR_NUM) {
                return 0;
            }
#if defined(QUICKTRANS_LATU) && defined(TARGET_X86_64) && !defined(CONFIG_SOFTMMU)
            if (ext == 5) {
                FT_LA_BSTRPICK_D_EMIT(&out, la_t0, ft_gpr(dst), 15, 8);
                ft_emit_shift_imm_flags(&out, fields, FT_LA_OPCODE_X86SRLI_B,
                                        FT_LA_OPCODE_X86SRL_B, la_t0, 8, count);
                FT_LA_SRLI_W_EMIT(&out, la_t0, la_t0, count);
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_t0, 15, 8);
                return out - code;
            }
#endif
            FT_LA_SRLI_D_EMIT(&out, la_t0, ft_gpr(dst), 8);
            src = la_t0;
            result = la_t0;
        } else if (width < 32) {
            src = ft_gpr(dst);
            result = la_t0;
        }
        if (width < 32 && ext == 5) {
            FT_LA_BSTRPICK_D_EMIT(&out, result, src, width - 1, 0);
            src = result;
        } else if (width == 8 && ext == 7) {
            FT_LA_EXT_W_B_EMIT(&out, result, src);
            src = result;
        } else if (width == 16 && ext == 7) {
            FT_LA_EXT_W_H_EMIT(&out, result, src);
            src = result;
        }
        switch (width) {
        case 8:
            x86_op = ext == 4 ? FT_LA_OPCODE_X86SLLI_B :
                     ext == 5 ? FT_LA_OPCODE_X86SRLI_B :
                                FT_LA_OPCODE_X86SRAI_B;
            x86_reg_op = ext == 4 ? FT_LA_OPCODE_X86SLL_B :
                         ext == 5 ? FT_LA_OPCODE_X86SRL_B :
                                    FT_LA_OPCODE_X86SRA_B;
            data_op = ext == 4 ? FT_LA_OPCODE_SLLI_W :
                      ext == 5 ? FT_LA_OPCODE_SRLI_W :
                                 FT_LA_OPCODE_SRAI_W;
            break;
        case 16:
            x86_op = ext == 4 ? FT_LA_OPCODE_X86SLLI_H :
                     ext == 5 ? FT_LA_OPCODE_X86SRLI_H :
                                FT_LA_OPCODE_X86SRAI_H;
            x86_reg_op = ext == 4 ? FT_LA_OPCODE_X86SLL_H :
                         ext == 5 ? FT_LA_OPCODE_X86SRL_H :
                                    FT_LA_OPCODE_X86SRA_H;
            data_op = ext == 4 ? FT_LA_OPCODE_SLLI_W :
                      ext == 5 ? FT_LA_OPCODE_SRLI_W :
                                 FT_LA_OPCODE_SRAI_W;
            break;
        case 32:
            x86_op = ext == 4 ? FT_LA_OPCODE_X86SLLI_W :
                     ext == 5 ? FT_LA_OPCODE_X86SRLI_W :
                                FT_LA_OPCODE_X86SRAI_W;
            x86_reg_op = ext == 4 ? FT_LA_OPCODE_X86SLL_W :
                         ext == 5 ? FT_LA_OPCODE_X86SRL_W :
                                    FT_LA_OPCODE_X86SRA_W;
            data_op = ext == 4 ? FT_LA_OPCODE_SLLI_W :
                      ext == 5 ? FT_LA_OPCODE_SRLI_W :
                                 FT_LA_OPCODE_SRAI_W;
            break;
        case 64:
            x86_op = ext == 4 ? FT_LA_OPCODE_X86SLLI_D :
                     ext == 5 ? FT_LA_OPCODE_X86SRLI_D :
                                FT_LA_OPCODE_X86SRAI_D;
            x86_reg_op = ext == 4 ? FT_LA_OPCODE_X86SLL_D :
                         ext == 5 ? FT_LA_OPCODE_X86SRL_D :
                                    FT_LA_OPCODE_X86SRA_D;
            data_op = ext == 4 ? FT_LA_OPCODE_SLLI_D :
                      ext == 5 ? FT_LA_OPCODE_SRLI_D :
                                 FT_LA_OPCODE_SRAI_D;
            break;
        default:
            return 0;
        }
        ft_emit_shift_imm_flags(&out, fields, x86_op, x86_reg_op,
                                src, width, count);
        ft_emit_raw(&out, ft_gpr3_imm12(data_op, result, src, count));
        if (width == 8) {
            if (ft_modrm_rm_is_high8(fields)) {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 15, 8);
            } else {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 7, 0);
            }
        } else if (width == 16) {
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 15, 0);
        } else if (width == 32 && !ft_omit_gpr_zext32(fields)) {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
        }
    }

    return (out - code);
}

static int ft_emit_rotate64_imm_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    bool is_rol = fields->kind == FT_ROL_RM64_IMM8;
    int dst;
    int count = fields->imm & 63;

    if (!ft_rex_w(fields) || fields->modrm_reg != (is_rol ? 0 : 1) ||
        fields->modrm_mod != 3) {
        return 0;
    }
    if (count == 0) {
        FT_LA_ORI_EMIT(&out, la_zero, la_zero, 0);
        return (out - code);
    }
    dst = ft_modrm_rm_index(fields);
    if (dst >= GPR_NUM) {
        return 0;
    }
    if (is_rol) {
        FT_FLAG1I(FT_LA_OPCODE_X86ROTLI_D, ft_gpr(dst), count);
        FT_LA_ROTRI_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 64 - count);
    } else {
        FT_FLAG1I(FT_LA_OPCODE_X86ROTRI_D, ft_gpr(dst), count);
        FT_LA_ROTRI_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), count);
    }
    return (out - code);
}

static int ft_emit_rorx_template(const FastTemplateFields *fields,
                                 TranslationBlock *tb, target_ulong pc,
                                 uint32_t *code)
{
    uint32_t *out = code;
    int width = fields->kind == FT_RORX_R64_RM64_IMM8 ? 64 : 32;
    int dst = fields->reg;
    int src;
    int count = fields->imm & (width - 1);

    (void)tb;

    if (dst < 0 || dst >= GPR_NUM) {
        return 0;
    }
    if (width == 64) {
        if (!ft_rex_w(fields) ||
            !ft_emit_load_rm64(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_ROTRI_D_EMIT(&out, ft_gpr(dst), src, count);
    } else {
        if (ft_rex_w(fields) ||
            !ft_emit_load_rm32(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_ROTRI_W_EMIT(&out, ft_gpr(dst), src, count);
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
    }

    return out - code;
}

static int ft_emit_shrx_template(const FastTemplateFields *fields,
                                 TranslationBlock *tb, target_ulong pc,
                                 uint32_t *code)
{
    uint32_t *out = code;
    int width = fields->kind == FT_SHRX_R64_RM_R ? 64 : 32;
    int dst = fields->reg;
    int count = fields->imm;
    int src;

    (void)tb;

    if (dst < 0 || dst >= GPR_NUM || count < 0 || count >= GPR_NUM) {
        return 0;
    }
    if (width == 64) {
        if (!ft_rex_w(fields) ||
            !ft_emit_load_rm64(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_SRL_D_EMIT(&out, ft_gpr(dst), src, ft_gpr(count));
    } else {
        if (ft_rex_w(fields) ||
            !ft_emit_load_rm32(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_SRL_W_EMIT(&out, ft_gpr(dst), src, ft_gpr(count));
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
    }

    return out - code;
}

static int ft_emit_shift_cl_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int dst;
    int ext = (fields->modrm >> 3) & 7;
    int count = ft_gpr(rcx_index);

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    bool byte_operand = fields->opcode0 == 0xd2;
    if (fields->modrm_mod != 3 && (ext == 5 || ext == 7) &&
        (byte_operand || (!ft_rex_w(fields) && fields->prefix2 == dt_X86_PREFIX_OPSIZE))) {
        return ft_emit_lats_narrow_right_mem(fields, pc, code, byte_operand ? 8 : 16,
                                             ext == 7, true, 0);
    }
#endif
    if (ext == 2 || ext == 3) {
        return ft_emit_rcl_rcr_template(fields, tb, pc, code);
    }
    if (ext == 6) {
        ext = 4;
    }

    if (fields->modrm_mod != 3) {
        int width = fields->opcode0 == 0xd2 ? 8 :
                    ft_rex_w(fields) ? 64 :
                    fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 16 : 32;
        int src;
        int result = la_t2;
        uint32_t x86_op;
        uint32_t data_op;
        uint32_t *count_zero_branch = NULL;
        int count_zero_reg = la_t4;

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
#if !defined(QUICKTRANS_LATU_I386)
        bool direct_rotate = true;
        if (ext == 0 && width == 64 && ft_rip_relative_mem(fields) &&
            ((pc + fields->size + fields->disp) & 7)) {
#ifdef HWCAP_LOONGARCH_UAL
            direct_rotate = (qemu_getauxval(AT_HWCAP) & HWCAP_LOONGARCH_UAL) != 0;
#else
            direct_rotate = false;
#endif
        }
        if (ext == 0 && (width == 8 || width == 64) && direct_rotate) {
            int addr;
            if (!ft_emit_rip_or_mem_addr(&out, fields, pc, &addr)) {
                return 0;
            }
            int offset = ft_mem_access_offset(fields, addr);
            if (addr == la_t2 || addr == la_t3 || addr == la_t4) {
                FT_LA_OR_EMIT(&out, la_t1, addr, la_zero);
                addr = la_t1;
            }
            if (width == 8) {
                FT_LA_LD_BU_EMIT(&out, la_t2, addr, offset);
            } else {
                FT_LA_LD_D_EMIT(&out, la_t2, addr, offset);
            }
            FT_LA_ANDI_EMIT(&out, la_t4, ft_gpr(rcx_index), width == 8 ? 31 : 63);
            uint32_t *zero_count = out++;
            FT_LA_SUB_D_EMIT(&out, la_t3, la_zero, ft_gpr(rcx_index));
            ft_emit_raw(&out, ft_gpr3(width == 8 ? FT_LA_OPCODE_ROTR_B :
                                      FT_LA_OPCODE_ROTR_D, la_t3, la_t2, la_t3));
            if (width == 8) {
                FT_LA_ST_B_EMIT(&out, la_t3, addr, offset);
            } else {
                FT_LA_ST_D_EMIT(&out, la_t3, addr, offset);
            }
            if (!fields->skip_flags) {
                FT_FLAG2(width == 8 ? FT_LA_OPCODE_X86ROTL_B :
                         FT_LA_OPCODE_X86ROTL_D, la_t2, la_t4);
                if (width == 8) {
                    FT_LA_ANDI_EMIT(&out, la_t3, la_t3, 1);
                    FT_MTFLAG(la_t3, CF_USEDEF_BIT);
                }
            }
            uint32_t *done = out++;
            *zero_count = FT_LA_BEQ(la_t4, la_zero, out - zero_count);
            if (width == 8) {
                FT_LA_ST_B_EMIT(&out, la_t2, addr, offset);
            } else {
                FT_LA_ST_D_EMIT(&out, la_t2, addr, offset);
            }
            *done = FT_LA_B(out - done);
            return out - code;
        }
#endif
        if (ext == 5 && width < 32) {
            if (width == 16) {
                if (!ft_emit_load_rm16_zext(&out, fields, pc, result)) {
                    return 0;
                }
            } else {
                int addr;
                if (!ft_emit_rip_or_mem_addr(&out, fields, pc, &addr)) {
                    return 0;
                }
                FT_LA_LD_BU_EMIT(&out, result, addr,
                                ft_mem_access_offset(fields, addr));
            }
            src = result;
        } else
#endif
        switch (width) {
        case 8:
            if (!ft_emit_load_rm8(&out, fields, pc, &src)) {
                return 0;
            }
            break;
        case 16:
            if (!ft_emit_load_rm16(&out, fields, pc, &src)) {
                return 0;
            }
            break;
        case 32:
            if (!ft_emit_load_rm32(&out, fields, pc, &src)) {
                return 0;
            }
            break;
        case 64:
            if (!ft_emit_load_rm64(&out, fields, pc, &src)) {
                return 0;
            }
            break;
        default:
            return 0;
        }

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (ext == 1 && width == 64) {
            FT_LA_ANDI_EMIT(&out, la_t4, ft_gpr(rcx_index), 63);
            count = la_t4;
        } else
#endif
        {
            FT_LA_BSTRPICK_D_EMIT(&out, la_t1, ft_gpr(rcx_index), 7, 0);
            count = la_t1;
        }
        if (ext == 0 || ext == 1) {
            uint32_t rot_op;
            int count_mask = width == 64 ? 63 : 31;
            int rotate_mask = width - 1;

            switch (width) {
            case 8:
                x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTL_B :
                                    FT_LA_OPCODE_X86ROTR_B;
                rot_op = FT_LA_OPCODE_ROTR_B;
                break;
            case 16:
                x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTL_H :
                                    FT_LA_OPCODE_X86ROTR_H;
                rot_op = FT_LA_OPCODE_ROTR_H;
                break;
            case 32:
                x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTL_W :
                                    FT_LA_OPCODE_X86ROTR_W;
                rot_op = FT_LA_OPCODE_ROTR_W;
                break;
            case 64:
                x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTL_D :
                                    FT_LA_OPCODE_X86ROTR_D;
                rot_op = FT_LA_OPCODE_ROTR_D;
                break;
            default:
                return 0;
            }
            int rotate_reg = la_t3;
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
            if (ext == 1 && width == 64) {
                rotate_reg = la_t4;
            } else
#endif
            {
                FT_LA_ANDI_EMIT(&out, la_t3, count, rotate_mask);
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
                if (width >= 32) {
                    count_zero_reg = la_t3;
                } else
#endif
                FT_LA_ANDI_EMIT(&out, la_t4, count, count_mask);
            }
            count_zero_branch = out;
            FT_LA_BEQ_EMIT(&out, count_zero_reg, la_zero, 0);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
            if (!fields->skip_flags) {
                FT_LA_OR_EMIT(&out, la_a0, src, la_zero);
                FT_LA_OR_EMIT(&out, la_a1, count, la_zero);
            }
#else
            FT_FLAG2(x86_op, src, count);
#endif
            if (ext == 0) {
                FT_LA_SUB_D_EMIT(&out, la_t3, la_zero, la_t3);
            }
            ft_emit_raw(&out, ft_gpr3(rot_op, result, src, rotate_reg));
            if (!fields->skip_flags && width < 32) {
                int cf_bit = ext == 0 ? 0 : width - 1;

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
                FT_LA_BSTRPICK_D_EMIT(&out, la_a2, result, cf_bit, cf_bit);
#else
                FT_LA_BSTRPICK_D_EMIT(&out, la_t4, result,
                                      cf_bit, cf_bit);
                FT_MTFLAG(la_t4, CF_USEDEF_BIT);
#endif
            }
        } else {
            if (width < 32 && ext == 5) {
#if !defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
                FT_LA_BSTRPICK_D_EMIT(&out, result, src, width - 1, 0);
                src = result;
#endif
            } else if (width == 8 && ext == 7) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
                /* All byte memory loads above are already signed. */
#else
                FT_LA_EXT_W_B_EMIT(&out, result, src);
                src = result;
#endif
            } else if (width == 16 && ext == 7) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
                if (ft_rip_relative_mem(fields) &&
                    ((pc + fields->size + fields->disp) & 1))
#endif
                {
                    FT_LA_EXT_W_H_EMIT(&out, result, src);
                    src = result;
                }
            }
            switch (width) {
            case 8:
                x86_op = ext == 4 ? FT_LA_OPCODE_X86SLL_B :
                         ext == 5 ? FT_LA_OPCODE_X86SRL_B :
                                    FT_LA_OPCODE_X86SRA_B;
                data_op = ext == 4 ? FT_LA_OPCODE_SLL_W :
                          ext == 5 ? FT_LA_OPCODE_SRL_W :
                                     FT_LA_OPCODE_SRA_W;
                break;
            case 16:
                x86_op = ext == 4 ? FT_LA_OPCODE_X86SLL_H :
                         ext == 5 ? FT_LA_OPCODE_X86SRL_H :
                                    FT_LA_OPCODE_X86SRA_H;
                data_op = ext == 4 ? FT_LA_OPCODE_SLL_W :
                          ext == 5 ? FT_LA_OPCODE_SRL_W :
                                     FT_LA_OPCODE_SRA_W;
                break;
            case 32:
                x86_op = ext == 4 ? FT_LA_OPCODE_X86SLL_W :
                         ext == 5 ? FT_LA_OPCODE_X86SRL_W :
                                    FT_LA_OPCODE_X86SRA_W;
                data_op = ext == 4 ? FT_LA_OPCODE_SLL_W :
                          ext == 5 ? FT_LA_OPCODE_SRL_W :
                                     FT_LA_OPCODE_SRA_W;
                break;
            case 64:
                x86_op = ext == 4 ? FT_LA_OPCODE_X86SLL_D :
                         ext == 5 ? FT_LA_OPCODE_X86SRL_D :
                                    FT_LA_OPCODE_X86SRA_D;
                data_op = ext == 4 ? FT_LA_OPCODE_SLL_D :
                          ext == 5 ? FT_LA_OPCODE_SRL_D :
                                     FT_LA_OPCODE_SRA_D;
                break;
            default:
                return 0;
            }
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
            if (!fields->skip_flags) {
                FT_LA_OR_EMIT(&out, la_a0, src, la_zero);
                FT_LA_OR_EMIT(&out, la_a1, count, la_zero);
            }
#else
            FT_FLAG2(x86_op, src, count);
#endif
            ft_emit_raw(&out, ft_gpr3(data_op, result, src, count));
        }

        switch (width) {
        case 8:
            if (!ft_emit_store_rm8(&out, fields, pc, result)) {
                return 0;
            }
            break;
        case 16:
            if (!ft_emit_store_rm16(&out, fields, pc, result)) {
                return 0;
            }
            break;
        case 32:
            if (!ft_emit_store_rm32(&out, fields, pc, result, false)) {
                return 0;
            }
            break;
        case 64:
            if (!ft_emit_store_rm64(&out, fields, pc, result)) {
                return 0;
            }
            break;
        default:
            return 0;
        }
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        FT_FLAG2(x86_op, la_a0, la_a1);
        if ((ext == 0 || ext == 1) && !fields->skip_flags && width < 32) {
            FT_MTFLAG(la_a2, CF_USEDEF_BIT);
        }
#endif
        if (ext == 0 || ext == 1) {
            *count_zero_branch = FT_LA_BEQ(count_zero_reg, la_zero,
                                           out - count_zero_branch);
        }
        return (out - code);
    }

    if ((ext != 0 && ext != 1 && ext != 4 && ext != 5 && ext != 7) ||
        fields->modrm_mod != 3) {
        return 0;
    }
    dst = ft_modrm_rm_index(fields);
    if (dst >= GPR_NUM) {
        return 0;
    }
    if (ext == 0 || ext == 1) {
        int width = fields->opcode0 == 0xd2 ? 8 :
                    ft_rex_w(fields) ? 64 :
                    fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 16 : 32;
        int src = ft_gpr(dst);
        int result = ft_gpr(dst);
        uint32_t x86_op;
        uint32_t rot_op;
        uint32_t *count_zero_branch;
        uint32_t *count_zero_target = NULL;
        int count_mask = width == 64 ? 63 : 31;
        int count_zero_reg = la_t3;

        FT_LA_BSTRPICK_D_EMIT(&out, la_t1, ft_gpr(rcx_index), 7, 0);
        if (width == 8 && ft_modrm_rm_is_high8(fields)) {
            dst = ft_modrm_rm_high8_base_index(fields);
            if (dst >= GPR_NUM) {
                return 0;
            }
            FT_LA_SRLI_D_EMIT(&out, la_t0, ft_gpr(dst), 8);
            src = la_t0;
            result = la_t0;
        } else if (width < 32) {
            result = la_t0;
        }
        switch (width) {
        case 8:
            x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTL_B :
                                FT_LA_OPCODE_X86ROTR_B;
            rot_op = FT_LA_OPCODE_ROTR_B;
            FT_LA_ANDI_EMIT(&out, la_t2, la_t1, 7);
            break;
        case 16:
            x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTL_H :
                                FT_LA_OPCODE_X86ROTR_H;
            rot_op = FT_LA_OPCODE_ROTR_H;
            FT_LA_ANDI_EMIT(&out, la_t2, la_t1, 15);
            break;
        case 32:
            x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTL_W :
                                FT_LA_OPCODE_X86ROTR_W;
            rot_op = FT_LA_OPCODE_ROTR_W;
            FT_LA_ANDI_EMIT(&out, la_t2, la_t1, 31);
            break;
        case 64:
            x86_op = ext == 0 ? FT_LA_OPCODE_X86ROTL_D :
                                FT_LA_OPCODE_X86ROTR_D;
            rot_op = FT_LA_OPCODE_ROTR_D;
            FT_LA_ANDI_EMIT(&out, la_t2, la_t1, 63);
            break;
        default:
            return 0;
        }
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (width >= 32) {
            count_zero_reg = la_t2;
        } else
#endif
        FT_LA_ANDI_EMIT(&out, la_t3, la_t1, count_mask);
        count_zero_branch = out;
        FT_LA_BEQ_EMIT(&out, count_zero_reg, la_zero, 0);
        FT_FLAG2(x86_op, src, la_t1);
        if (ext == 0) {
            FT_LA_SUB_D_EMIT(&out, la_t2, la_zero, la_t2);
        }
        ft_emit_raw(&out, ft_gpr3(rot_op, result, src, la_t2));
        if (!fields->skip_flags && width < 32) {
            int cf_bit = ext == 0 ? 0 : width - 1;

            FT_LA_BSTRPICK_D_EMIT(&out, la_t3, result,
                                  cf_bit, cf_bit);
            FT_MTFLAG(la_t3, CF_USEDEF_BIT);
        }
        if (width == 8) {
            if (ft_modrm_rm_is_high8(fields)) {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 15, 8);
            } else {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 7, 0);
            }
        } else if (width == 16) {
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 15, 0);
        } else if (width == 32) {
            /* Both count paths join here, even when the clear is omitted. */
            count_zero_target = out;
            if (!ft_omit_gpr_zext32(fields)) {
                FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
            }
        }
        *count_zero_branch = FT_LA_BEQ(count_zero_reg, la_zero,
                                       (width == 32 ? count_zero_target : out) -
                                       count_zero_branch);
        return (out - code);
    }

    {
        int width = fields->opcode0 == 0xd2 ? 8 :
                    ft_rex_w(fields) ? 64 :
                    fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 16 : 32;
        int src = ft_gpr(dst);
        int result = ft_gpr(dst);
        uint32_t x86_op;
        uint32_t data_op;

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (width == 32 && ext == 5 && dst == rcx_index) {
            /* Both word-shift instructions use only these five count bits. */
            count = src;
        } else
#elif defined(CONFIG_SOFTMMU)
        if (fields->skip_flags && width >= 32) {
            /* Native W/D shifts already mask the count to five/six bits. */
            count = ft_gpr(rcx_index);
        } else
#endif
        {
            FT_LA_BSTRPICK_D_EMIT(&out, la_t1, ft_gpr(rcx_index), 7, 0);
            count = la_t1;
        }
        if (width == 8 && ft_modrm_rm_is_high8(fields)) {
            dst = ft_modrm_rm_high8_base_index(fields);
            if (dst >= GPR_NUM) {
                return 0;
            }
            FT_LA_SRLI_D_EMIT(&out, la_t0, ft_gpr(dst), 8);
            src = la_t0;
            result = la_t0;
        } else if (width < 32) {
            src = ft_gpr(dst);
            result = la_t0;
        }
        if (width < 32 && ext == 5) {
            FT_LA_BSTRPICK_D_EMIT(&out, result, src, width - 1, 0);
            src = result;
        } else if (width == 8 && ext == 7) {
            FT_LA_EXT_W_B_EMIT(&out, result, src);
            src = result;
        } else if (width == 16 && ext == 7) {
            FT_LA_EXT_W_H_EMIT(&out, result, src);
            src = result;
        }
        switch (width) {
        case 8:
            x86_op = ext == 4 ? FT_LA_OPCODE_X86SLL_B :
                     ext == 5 ? FT_LA_OPCODE_X86SRL_B :
                                FT_LA_OPCODE_X86SRA_B;
            data_op = ext == 4 ? FT_LA_OPCODE_SLL_W :
                      ext == 5 ? FT_LA_OPCODE_SRL_W :
                                 FT_LA_OPCODE_SRA_W;
            break;
        case 16:
            x86_op = ext == 4 ? FT_LA_OPCODE_X86SLL_H :
                     ext == 5 ? FT_LA_OPCODE_X86SRL_H :
                                FT_LA_OPCODE_X86SRA_H;
            data_op = ext == 4 ? FT_LA_OPCODE_SLL_W :
                      ext == 5 ? FT_LA_OPCODE_SRL_W :
                                 FT_LA_OPCODE_SRA_W;
            break;
        case 32:
            x86_op = ext == 4 ? FT_LA_OPCODE_X86SLL_W :
                     ext == 5 ? FT_LA_OPCODE_X86SRL_W :
                                FT_LA_OPCODE_X86SRA_W;
            data_op = ext == 4 ? FT_LA_OPCODE_SLL_W :
                      ext == 5 ? FT_LA_OPCODE_SRL_W :
                                 FT_LA_OPCODE_SRA_W;
            break;
        case 64:
            x86_op = ext == 4 ? FT_LA_OPCODE_X86SLL_D :
                     ext == 5 ? FT_LA_OPCODE_X86SRL_D :
                                FT_LA_OPCODE_X86SRA_D;
            data_op = ext == 4 ? FT_LA_OPCODE_SLL_D :
                      ext == 5 ? FT_LA_OPCODE_SRL_D :
                                 FT_LA_OPCODE_SRA_D;
            break;
        default:
            return 0;
        }
        FT_FLAG2(x86_op, src, count);
        ft_emit_raw(&out, ft_gpr3(data_op, result, src, count));
        if (width == 8) {
            if (ft_modrm_rm_is_high8(fields)) {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 15, 8);
            } else {
                FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 7, 0);
            }
        } else if (width == 16) {
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), result, 15, 0);
        } else if (width == 32 && !ft_omit_gpr_zext32(fields)) {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
        }
    }

    return (out - code);
}

static int ft_shld_shrd_width(const FastTemplateFields *fields)
{
    if (ft_rex_w(fields)) {
        return 64;
    }
    if (fields->prefix2 == dt_X86_PREFIX_OPSIZE) {
        return 16;
    }
    return 32;
}

static uint32_t ft_shld_shrd_x86_op(bool is_shld, bool is_imm, int width)
{
    if (is_shld) {
        if (is_imm) {
            return width == 64 ? FT_LA_OPCODE_X86SLLI_D :
                   width == 32 ? FT_LA_OPCODE_X86SLLI_W :
                                 FT_LA_OPCODE_X86SLLI_H;
        }
        return width == 64 ? FT_LA_OPCODE_X86SLL_D :
               width == 32 ? FT_LA_OPCODE_X86SLL_W :
                             FT_LA_OPCODE_X86SLL_H;
    }
    if (is_imm) {
        return width == 64 ? FT_LA_OPCODE_X86SRLI_D :
               width == 32 ? FT_LA_OPCODE_X86SRLI_W :
                             FT_LA_OPCODE_X86SRLI_H;
    }
    return width == 64 ? FT_LA_OPCODE_X86SRL_D :
           width == 32 ? FT_LA_OPCODE_X86SRL_W :
                         FT_LA_OPCODE_X86SRL_H;
}

static uint32_t ft_shld_shrd_x86_and_op(int width)
{
    return width == 64 ? FT_LA_OPCODE_X86AND_D :
           width == 32 ? FT_LA_OPCODE_X86AND_W :
                         FT_LA_OPCODE_X86AND_H;
}

static void ft_emit_mask_to_width(uint32_t **out, int dst, int src, int width)
{
    if (width == 64) {
        FT_LA_OR_EMIT(out, dst, src, la_zero);
    } else {
        FT_LA_BSTRPICK_D_EMIT(out, dst, src, width - 1, 0);
    }
}

static bool ft_emit_load_shld_shrd_rm(uint32_t **out,
                                     const FastTemplateFields *fields,
                                     target_ulong pc, int width, int *value)
{
    return width == 64 ? ft_emit_load_rm64(out, fields, pc, value) :
           width == 32 ? ft_emit_load_rm32(out, fields, pc, value) :
                         ft_emit_load_rm16(out, fields, pc, value);
}

static bool ft_emit_store_shld_shrd_rm(uint32_t **out,
                                      const FastTemplateFields *fields,
                                      target_ulong pc, int width, int value)
{
    return width == 64 ? ft_emit_store_rm64(out, fields, pc, value) :
           width == 32 ? ft_emit_store_rm32(out, fields, pc, value,
                                           !ft_omit_gpr_zext32(fields)) :
                         ft_emit_store_rm16(out, fields, pc, value);
}

static void ft_emit_toggle_of_from_bit0(uint32_t **out, int flags,
                                        int value, int temp)
{
    FT_LA_ANDI_EMIT(out, temp, value, 1);
    FT_LA_SLLI_D_EMIT(out, temp, temp, 11);
    FT_LA_XOR_EMIT(out, flags, flags, temp);
}

static void ft_emit_double_shift16_flags(uint32_t **out, bool left,
                                         int rotated)
{
    /* The last bit shifted out and the previous sign are still in
     * the rotated pair. PF, ZF and SF depend on the low word alone. */
    FT_LA_BSTRPICK_D_EMIT(out, la_t0, rotated, left ? 16 : 31, left ? 16 : 31);
    FT_LA_SRLI_W_EMIT(out, la_t1, rotated, left ? 16 : 14);
    FT_LA_SRLI_W_EMIT(out, la_t3, rotated, 15);
    FT_LA_XOR_EMIT(out, la_t1, la_t1, la_t3);
    FT_LA_BSTRINS_D_EMIT(out, la_t0, la_t1, 11, 11);
    ft_emit_raw(out, ft_gpr2(FT_LA_OPCODE_X86AND_H, rotated, rotated));
    FT_LA_X86MTFLAG_EMIT(out, la_t0, 0x21);
}

/* The 16-bit double shifts mask the count to five bits. Rotate the two
 * words together, including when the count passes the width of one word. */
static void ft_emit_double_shift16(uint32_t **out, bool left, bool immediate,
                                   unsigned count, bool skip_flags)
{
    FT_LA_BSTRINS_D_EMIT(out, la_t0, la_t1, 31, 16);
    if (immediate) {
        FT_LA_ROTRI_W_EMIT(out, la_t2, la_t0, left ? 32 - count : count);
    } else {
        int rotation = la_t4;
        if (left) {
            FT_LA_SUB_W_EMIT(out, la_t3, la_zero, la_t4);
            rotation = la_t3;
        }
        FT_LA_ROTR_W_EMIT(out, la_t2, la_t0, rotation);
    }
    if (!skip_flags) {
        ft_emit_double_shift16_flags(out, left, la_t2);
    }
}

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
static bool ft_double_shift_zero_preserves_register(const FastTemplateFields *fields)
{
    int width = ft_shld_shrd_width(fields);

    /* Zero-count writes to r32 must still clear the upper half. */
    bool unchanged = width != 32;
#ifdef QUICKTRANS_LATU_I386
    unchanged |= ft_omit_gpr_zext32(fields);
#endif
    return fields->modrm_mod == 3 && unchanged &&
           (fields->imm & (width == 64 ? 63 : 31)) == 0 &&
           fields->prefix0 != dt_X86_PREFIX_LOCK &&
           ft_modrm_reg_index(fields) < GPR_NUM &&
           ft_modrm_rm_index(fields) < GPR_NUM;
}
#endif

#if defined(QUICKTRANS_LATU_I386) && !defined(CONFIG_SOFTMMU)
static int ft_emit_i386_double_shift_mem32_cl(const FastTemplateFields *fields,
                                              target_ulong pc, uint32_t *code,
                                              bool is_shld, int src)
{
    uint32_t *out = code;
    int addr;

    if (src >= GPR_NUM || !ft_emit_mem_addr(&out, fields, &addr)) {
        return 0;
    }
    FT_LA_LD_W_EMIT(&out, la_t2, addr, ft_mem_access_offset(fields, addr));
    FT_LA_ANDI_EMIT(&out, la_t4, ft_gpr(rcx_index), 31);
    uint32_t *zero = out;
    FT_LA_BEQ_EMIT(&out, la_t4, la_zero, 0);
    FT_LA_ADDI_D_EMIT(&out, la_t3, la_zero, 32);
    FT_LA_SUB_D_EMIT(&out, la_t3, la_t3, la_t4);
    if (is_shld) {
        FT_LA_SLL_W_EMIT(&out, la_t0, la_t2, la_t4);
        FT_LA_SRL_W_EMIT(&out, la_t1, ft_gpr(src), la_t3);
    } else {
        FT_LA_SRL_W_EMIT(&out, la_t0, la_t2, la_t4);
        FT_LA_SLL_W_EMIT(&out, la_t1, ft_gpr(src), la_t3);
    }
    if (!fields->skip_flags) {
        ft_emit_raw(&out, ft_gpr2(ft_shld_shrd_x86_op(is_shld, false, 32),
                                  la_t2, la_t4));
    }
    FT_LA_OR_EMIT(&out, la_t2, la_t0, la_t1);
    if (!fields->skip_flags) {
        FT_LA_X86MFFLAG_EMIT(&out, la_t1, 0x21);
        if (!is_shld) {
            FT_LA_ADDI_D_EMIT(&out, la_t3, la_t4, -1);
            FT_LA_MASKNEZ_EMIT(&out, la_t3, ft_gpr(src), la_t3);
            ft_emit_toggle_of_from_bit0(&out, la_t1, la_t3, la_t3);
        }
        ft_emit_raw(&out, ft_gpr2(ft_shld_shrd_x86_and_op(32), la_t2, la_t2));
        FT_LA_X86MTFLAG_EMIT(&out, la_t1, 0x21);
    }
    /* The zero-count path writes the original value without changing flags. */
    *zero = FT_LA_BEQ(la_t4, la_zero, out - zero);
    if (!ft_emit_store_shld_shrd_rm(&out, fields, pc, 32, la_t2)) {
        return 0;
    }
    return out - code;
}
#endif

static int ft_emit_shld_shrd_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    bool is_shld = fields->kind == FT_SHLD_RM_R_IMM8 ||
                   fields->kind == FT_SHLD_RM_R_CL;
    bool is_imm = fields->kind == FT_SHLD_RM_R_IMM8 ||
                  fields->kind == FT_SHRD_RM_R_IMM8;
    bool is_mem = fields->modrm_mod != 3;
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    bool defer_flags = is_mem && !fields->skip_flags;
#else
    bool defer_flags = false;
#endif
    int width = ft_shld_shrd_width(fields);
    int mask = width == 64 ? 63 : 31;
    int src = ft_modrm_reg_index(fields);
    int dst_value;
    uint32_t x86_op;
    int flag_input = la_t0;
    uint32_t *count_zero_branch = NULL;

#if defined(QUICKTRANS_LATU_I386) && !defined(CONFIG_SOFTMMU)
    if (!is_imm && width == 32 && fields->modrm_mod != 3) {
        return ft_emit_i386_double_shift_mem32_cl(fields, pc, code, is_shld, src);
    }
    if (is_imm && (fields->imm & mask) == 0 && fields->modrm_mod != 3 &&
        fields->addr32 && fields->segment < 0) {
        int addr;
        int offset;

        if (src >= GPR_NUM || !ft_emit_mem_addr(&out, fields, &addr)) {
            return 0;
        }
        offset = ft_mem_access_offset(fields, addr);
        /* Keep the computed address live across both faulting accesses.
         * A zero count preserves flags and still checks write permission. */
        if (width == 16) {
            FT_LA_LD_H_EMIT(&out, la_t3, addr, offset);
            FT_LA_ST_H_EMIT(&out, la_t3, addr, offset);
        } else {
            FT_LA_LD_W_EMIT(&out, la_t3, addr, offset);
            FT_LA_ST_W_EMIT(&out, la_t3, addr, offset);
        }
        return out - code;
    }
#endif

    if (src >= GPR_NUM ||
        !ft_emit_load_shld_shrd_rm(&out, fields, pc, width, &dst_value)) {
        return 0;
    }

    if (is_imm && (fields->imm & mask) == 0) {
        /* Keep the memory read/write: zero count does not suppress faults.
         * An r32 destination still clears its upper half; flags are unchanged.
         */
        if (is_mem) {
            if (!ft_emit_store_shld_shrd_rm(&out, fields, pc, width, dst_value)) {
                return 0;
            }
        } else if (width == 32) {
#if defined(QUICKTRANS_LATU_I386) && !defined(CONFIG_SOFTMMU)
            if (ft_double_shift_zero_preserves_register(fields)) {
                return 0;
            }
#endif
            int dst = ft_modrm_rm_index(fields);
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), ft_gpr(dst), 31, 0);
        }
        if (out == code) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
            if (ft_double_shift_zero_preserves_register(fields)) {
                return 0;
            }
#endif
            FT_LA_NOP_EMIT(&out);
        }
        return out - code;
    }

    x86_op = ft_shld_shrd_x86_op(is_shld, is_imm, width);
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
#ifdef QUICKTRANS_LATU_I386
    if (width == 32) {
#else
    if (width == 32 && is_imm) {
#endif
        flag_input = dst_value;
    } else
#endif
    {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (width != 64 || dst_value != la_t0)
#endif
        {
            ft_emit_mask_to_width(&out, la_t0, dst_value, width);
        }
        ft_emit_mask_to_width(&out, la_t1, ft_gpr(src), width);
    }

    if (width == 16) {
        if (!is_imm) {
            FT_LA_ANDI_EMIT(&out, la_t4, ft_gpr(rcx_index), mask);
            count_zero_branch = out;
            FT_LA_BEQ_EMIT(&out, la_t4, la_zero, 0);
        }
        ft_emit_double_shift16(&out, is_shld, is_imm, fields->imm & mask,
                               fields->skip_flags || defer_flags);
    } else if (is_imm) {
        int count = fields->imm & mask;
        int other_count = width - count;

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (width == 32) {
            if (is_shld) {
                FT_LA_SLLI_W_EMIT(&out, la_t2, dst_value, count);
                FT_LA_SRLI_W_EMIT(&out, la_t1, ft_gpr(src), other_count);
            } else {
                FT_LA_SRLI_W_EMIT(&out, la_t2, dst_value, count);
                FT_LA_SLLI_W_EMIT(&out, la_t1, ft_gpr(src), other_count);
            }
        } else
#endif
        if (is_shld) {
            FT_LA_SLLI_D_EMIT(&out, la_t2, la_t0, count);
            FT_LA_SRLI_D_EMIT(&out, la_t1, la_t1, other_count);
        } else {
            FT_LA_SRLI_D_EMIT(&out, la_t2, la_t0, count);
            FT_LA_SLLI_D_EMIT(&out, la_t1, la_t1, other_count);
        }
        FT_LA_OR_EMIT(&out, la_t2, la_t2, la_t1);
        if (!fields->skip_flags && !defer_flags) {
            ft_emit_raw(&out, ft_gpr1_imm(x86_op, flag_input, count));
            FT_LA_X86MFFLAG_EMIT(&out, la_t1, 0x21);
            if (!is_shld && count == 1) {
                ft_emit_toggle_of_from_bit0(&out, la_t1, ft_gpr(src), la_t3);
            }
            ft_emit_raw(&out, ft_gpr2(ft_shld_shrd_x86_and_op(width),
                                      la_t2, la_t2));
            FT_LA_X86MTFLAG_EMIT(&out, la_t1, 0x21);
        }
    } else {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        FT_LA_ANDI_EMIT(&out, la_t4, ft_gpr(rcx_index), mask);
#else
        FT_LA_BSTRPICK_D_EMIT(&out, la_t3, ft_gpr(rcx_index), 7, 0);
        FT_LA_ANDI_EMIT(&out, la_t4, la_t3, mask);
#endif
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (!is_mem && width == 32) {
            /* The zero-count branch skips writeback. Clear the upper half
             * after capturing both operands and CL, including aliases. */
            int dst = ft_gpr(ft_modrm_rm_index(fields));
            FT_LA_BSTRPICK_D_EMIT(&out, dst, dst, 31, 0);
        }
#endif
        count_zero_branch = out;
        FT_LA_BEQ_EMIT(&out, la_t4, la_zero, 0);
        FT_LA_ADDI_D_EMIT(&out, la_t3, la_zero, width);
        FT_LA_SUB_D_EMIT(&out, la_t3, la_t3, la_t4);
#if defined(QUICKTRANS_LATU_I386) && !defined(CONFIG_SOFTMMU)
        /* The 16-bit case was handled above. Word shifts select the low
         * 32 bits of both operands without extending them first. */
        if (is_shld) {
            FT_LA_SLL_W_EMIT(&out, la_t2, dst_value, la_t4);
            FT_LA_SRL_W_EMIT(&out, la_t1, ft_gpr(src), la_t3);
        } else {
            FT_LA_SRL_W_EMIT(&out, la_t2, dst_value, la_t4);
            FT_LA_SLL_W_EMIT(&out, la_t1, ft_gpr(src), la_t3);
        }
#else
        if (is_shld) {
            FT_LA_SLL_D_EMIT(&out, la_t2, la_t0, la_t4);
            FT_LA_SRL_D_EMIT(&out, la_t1, la_t1, la_t3);
        } else {
            FT_LA_SRL_D_EMIT(&out, la_t2, la_t0, la_t4);
            FT_LA_SLL_D_EMIT(&out, la_t1, la_t1, la_t3);
        }
#endif
        FT_LA_OR_EMIT(&out, la_t2, la_t2, la_t1);
        if (!fields->skip_flags && !defer_flags) {
#if defined(QUICKTRANS_LATU_I386) && !defined(CONFIG_SOFTMMU)
            ft_emit_raw(&out, ft_gpr2(x86_op, flag_input, la_t4));
#else
            ft_emit_raw(&out, ft_gpr2(x86_op, la_t0, la_t4));
#endif
            FT_LA_X86MFFLAG_EMIT(&out, la_t1, 0x21);
            if (!is_shld) {
                FT_LA_ADDI_D_EMIT(&out, la_t3, la_t4, -1);
                FT_LA_MASKNEZ_EMIT(&out, la_t3, ft_gpr(src), la_t3);
                ft_emit_toggle_of_from_bit0(&out, la_t1, la_t3, la_t3);
            }
            ft_emit_raw(&out, ft_gpr2(ft_shld_shrd_x86_and_op(width),
                                      la_t2, la_t2));
            FT_LA_X86MTFLAG_EMIT(&out, la_t1, 0x21);
        }
    }

    if (defer_flags) {
        if (width != 16) {
            FT_LA_OR_EMIT(&out, la_a0, la_t0, la_zero);
            if (!is_imm) {
                FT_LA_OR_EMIT(&out, la_a2, la_t4, la_zero);
            }
        }
        FT_LA_OR_EMIT(&out, la_a1, la_t2, la_zero);
        if (!ft_emit_store_shld_shrd_rm(&out, fields, pc, width, la_a1)) {
            return 0;
        }
        if (width == 16) {
            ft_emit_double_shift16_flags(&out, is_shld, la_a1);
        } else if (is_imm) {
            int count = fields->imm & mask;
            ft_emit_raw(&out, ft_gpr1_imm(x86_op, la_a0, count));
            FT_LA_X86MFFLAG_EMIT(&out, la_t1, 0x21);
            if (!is_shld && count == 1) {
                ft_emit_toggle_of_from_bit0(&out, la_t1, ft_gpr(src), la_t3);
            }
            ft_emit_raw(&out, ft_gpr2(ft_shld_shrd_x86_and_op(width),
                                      la_a1, la_a1));
            FT_LA_X86MTFLAG_EMIT(&out, la_t1, 0x21);
        } else {
            ft_emit_raw(&out, ft_gpr2(x86_op, la_a0, la_a2));
            FT_LA_X86MFFLAG_EMIT(&out, la_t1, 0x21);
            if (!is_shld) {
                FT_LA_ADDI_D_EMIT(&out, la_t3, la_a2, -1);
                FT_LA_MASKNEZ_EMIT(&out, la_t3, ft_gpr(src), la_t3);
                ft_emit_toggle_of_from_bit0(&out, la_t1, la_t3, la_t3);
            }
            ft_emit_raw(&out, ft_gpr2(ft_shld_shrd_x86_and_op(width),
                                      la_a1, la_a1));
            FT_LA_X86MTFLAG_EMIT(&out, la_t1, 0x21);
        }
    } else if (!ft_emit_store_shld_shrd_rm(&out, fields, pc, width, la_t2)) {
        return 0;
    }

    if (count_zero_branch) {
        *count_zero_branch = FT_LA_BEQ(la_t4, la_zero,
                                       out - count_zero_branch);
    }
    return (out - code);
}

static int ft_emit_shr_rm_imm_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;
    int lhs;
    int count = fields->kind == FT_SHR_RM8_ONE ? 1 : fields->imm & 31;

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    if (fields->modrm_mod != 3) {
        int width = fields->kind == FT_SHR_RM16_IMM8 ? 16 : 8;
        return ft_emit_lats_narrow_right_mem(fields, pc, code, width, false,
                                             false, count);
    }
#endif
    switch (fields->kind) {
    case FT_SHR_RM8_IMM8:
    case FT_SHR_RM8_ONE:
        if (fields->modrm_reg != 5 ||
            count <= 0 || count >= 8 ||
            !ft_emit_load_rm8(&out, fields, pc, &lhs)) {
            return 0;
        }
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (fields->modrm_mod != 3 && !fields->skip_flags) {
            FT_LA_OR_EMIT(&out, la_a0, lhs, la_zero);
        } else {
            FT_FLAG1I(FT_LA_OPCODE_X86SRLI_B, lhs, count);
        }
        FT_LA_BSTRPICK_D_EMIT(&out, la_t2, lhs, 7, 0);
        FT_LA_SRLI_W_EMIT(&out, la_t2, la_t2, count);
        if (!ft_emit_store_rm8(&out, fields, pc, la_t2)) {
            return 0;
        }
        if (fields->modrm_mod != 3) {
            FT_FLAG1I(FT_LA_OPCODE_X86SRLI_B, la_a0, count);
        }
#else
        FT_FLAG1I(FT_LA_OPCODE_X86SRLI_B, lhs, count);
        FT_LA_BSTRPICK_D_EMIT(&out, la_t2, lhs, 7, 0);
        FT_LA_SRLI_W_EMIT(&out, la_t2, la_t2, count);
        if (!ft_emit_store_rm8(&out, fields, pc, la_t2)) {
            return 0;
        }
#endif
        break;
    case FT_SHR_RM16_IMM8:
        if (ft_rex_w(fields) || fields->modrm_reg != 5 ||
            count <= 0 || count >= 16 ||
            !ft_emit_load_rm16(&out, fields, pc, &lhs)) {
            return 0;
        }
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (fields->modrm_mod != 3 && !fields->skip_flags) {
            FT_LA_OR_EMIT(&out, la_a0, lhs, la_zero);
        } else {
            FT_FLAG1I(FT_LA_OPCODE_X86SRLI_H, lhs, count);
        }
        FT_LA_BSTRPICK_D_EMIT(&out, la_t2, lhs, 15, 0);
        FT_LA_SRLI_W_EMIT(&out, la_t2, la_t2, count);
        if (!ft_emit_store_rm16(&out, fields, pc, la_t2)) {
            return 0;
        }
        if (fields->modrm_mod != 3) {
            FT_FLAG1I(FT_LA_OPCODE_X86SRLI_H, la_a0, count);
        }
#else
        FT_FLAG1I(FT_LA_OPCODE_X86SRLI_H, lhs, count);
        FT_LA_BSTRPICK_D_EMIT(&out, la_t2, lhs, 15, 0);
        FT_LA_SRLI_W_EMIT(&out, la_t2, la_t2, count);
        if (!ft_emit_store_rm16(&out, fields, pc, la_t2)) {
            return 0;
        }
#endif
        break;
    default:
        return 0;
    }

    return (out - code);
}
