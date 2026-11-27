/*
 * SPDX-FileCopyrightText: 2026 LATX Project Authors
 *
 * SPDX-License-Identifier: MIT
 */

/* Generic ALU FastTemplateFields emit helpers. */

static uint32_t ft_alu_x86_op(FastAluOp op, int width)
{
    switch (op) {
    case FT_ALU_ADD:
        return width == 64 ? FT_LA_OPCODE_X86ADD_D :
               width == 32 ? FT_LA_OPCODE_X86ADD_W :
               width == 16 ? FT_LA_OPCODE_X86ADD_H : FT_LA_OPCODE_X86ADD_B;
    case FT_ALU_OR:
        return width == 64 ? FT_LA_OPCODE_X86OR_D :
               width == 32 ? FT_LA_OPCODE_X86OR_W :
               width == 16 ? FT_LA_OPCODE_X86OR_H : FT_LA_OPCODE_X86OR_B;
    case FT_ALU_ADC:
        return width == 64 ? FT_LA_OPCODE_X86ADC_D :
               width == 32 ? FT_LA_OPCODE_X86ADC_W :
               width == 16 ? FT_LA_OPCODE_X86ADC_H : FT_LA_OPCODE_X86ADC_B;
    case FT_ALU_SBB:
        return width == 64 ? FT_LA_OPCODE_X86SBC_D :
               width == 32 ? FT_LA_OPCODE_X86SBC_W :
               width == 16 ? FT_LA_OPCODE_X86SBC_H : FT_LA_OPCODE_X86SBC_B;
    case FT_ALU_AND:
    case FT_ALU_TEST:
        return width == 64 ? FT_LA_OPCODE_X86AND_D :
               width == 32 ? FT_LA_OPCODE_X86AND_W :
               width == 16 ? FT_LA_OPCODE_X86AND_H : FT_LA_OPCODE_X86AND_B;
    case FT_ALU_SUB:
    case FT_ALU_CMP:
        return width == 64 ? FT_LA_OPCODE_X86SUB_D :
               width == 32 ? FT_LA_OPCODE_X86SUB_W :
               width == 16 ? FT_LA_OPCODE_X86SUB_H : FT_LA_OPCODE_X86SUB_B;
    case FT_ALU_XOR:
        return width == 64 ? FT_LA_OPCODE_X86XOR_D :
               width == 32 ? FT_LA_OPCODE_X86XOR_W :
               width == 16 ? FT_LA_OPCODE_X86XOR_H : FT_LA_OPCODE_X86XOR_B;
    default:
        return 0;
    }
}

static uint32_t ft_alu_data_op(FastAluOp op, int width)
{
    switch (op) {
    case FT_ALU_ADD:
        return width == 64 ? FT_LA_OPCODE_ADD_D : FT_LA_OPCODE_ADD_W;
    case FT_ALU_OR:
        return FT_LA_OPCODE_OR;
    case FT_ALU_ADC:
        return width == 64 ? FT_LA_OPCODE_ADC_D :
               width == 32 ? FT_LA_OPCODE_ADC_W :
               width == 16 ? FT_LA_OPCODE_ADC_H : FT_LA_OPCODE_ADC_B;
    case FT_ALU_SBB:
        return width == 64 ? FT_LA_OPCODE_SBC_D :
               width == 32 ? FT_LA_OPCODE_SBC_W :
               width == 16 ? FT_LA_OPCODE_SBC_H : FT_LA_OPCODE_SBC_B;
    case FT_ALU_AND:
        return FT_LA_OPCODE_AND;
    case FT_ALU_SUB:
        return width == 64 ? FT_LA_OPCODE_SUB_D : FT_LA_OPCODE_SUB_W;
    case FT_ALU_XOR:
        return FT_LA_OPCODE_XOR;
    default:
        return 0;
    }
}

static bool ft_alu_writes_dst(FastAluOp op)
{
    return op != FT_ALU_CMP && op != FT_ALU_TEST;
}

static bool ft_alu_uses_cf(FastAluOp op)
{
    return op == FT_ALU_ADC || op == FT_ALU_SBB;
}

static bool ft_emit_alu_flag(uint32_t **out,
                             const FastTemplateFields *fields,
                             FastAluOp op, int width, int lhs, int rhs)
{
    uint32_t x86_op = ft_alu_x86_op(op, width);

    if (!x86_op) {
        return false;
    }
    if (!fields->skip_flags) {
        ft_emit_raw(out, ft_gpr2(x86_op, lhs, rhs));
    }
    return true;
}

static bool ft_emit_alu_load_rm(uint32_t **out,
                                const FastTemplateFields *fields,
                                target_ulong pc, int width, int *value)
{
    switch (width) {
    case 64:
        return ft_rex_w(fields) && ft_emit_load_rm64(out, fields, pc, value);
    case 32:
        return !ft_rex_w(fields) && ft_emit_load_rm32(out, fields, pc, value);
    case 16:
        return !ft_rex_w(fields) && ft_emit_load_rm16(out, fields, pc, value);
    case 8:
        return !ft_rex_w(fields) && ft_emit_load_rm8(out, fields, pc, value);
    default:
        return false;
    }
}

static bool ft_emit_alu_store_rm(uint32_t **out,
                                 const FastTemplateFields *fields,
                                 target_ulong pc, int width, int value)
{
    if (width == 64 && fields->modrm_mod == 3 &&
        fields->modrm_rm_index < GPR_NUM &&
        value == ft_gpr(fields->modrm_rm_index)) {
        return true;
    }
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
    /* Ordinary register RM_R results already reside in their destination. */
    if (width == 32 && fields->modrm_mod == 3 &&
#ifdef QUICKTRANS_LATU
        fields->alu_op == FT_ALU_ADD &&
#endif
        fields->alu_form == FT_ALU_FORM_RM_R &&
        !ft_alu_uses_cf(fields->alu_op) &&
        fields->modrm_rm_index < GPR_NUM &&
        value == ft_gpr(fields->modrm_rm_index)) {
        if (!ft_omit_gpr_zext32(fields)) {
            FT_LA_BSTRPICK_D_EMIT(out, value, value, 31, 0);
        }
        return true;
    }
#endif
    switch (width) {
    case 64:
        return ft_emit_store_rm64(out, fields, pc, value);
    case 32:
        /* false omits only the helper's final clear; its OR copy remains. */
        return ft_emit_store_rm32(out, fields, pc, value,
                                  fields->modrm_mod == 3 &&
                                  !ft_omit_gpr_zext32(fields));
    case 16:
        return ft_emit_store_rm16(out, fields, pc, value);
    case 8:
        return ft_emit_store_rm8(out, fields, pc, value);
    default:
        return false;
    }
}

static bool ft_emit_alu_modrm_reg_value(uint32_t **out,
                                        const FastTemplateFields *fields,
                                        int width, int scratch, int *value)
{
    int reg;

    if (width == 8 && ft_modrm_reg_is_high8(fields)) {
        reg = ft_modrm_reg_high8_base_index(fields);
        if (reg >= GPR_NUM) {
            return false;
        }
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        /* Both CMP operand orders load the r/m operand before ModRM.reg. */
        if (fields->alu_op == FT_ALU_CMP && fields->modrm_mod == 3 &&
            fields->modrm_rm == fields->modrm_reg) {
            *value = la_t0;
            return true;
        }
#endif
        FT_LA_SRLI_D_EMIT(out, scratch, ft_gpr(reg), 8);
        *value = scratch;
        return true;
    }

    reg = ft_modrm_reg_index(fields);
    if (reg >= GPR_NUM) {
        return false;
    }
    *value = ft_gpr(reg);
    return true;
}

static bool ft_emit_alu_store_modrm_reg(uint32_t **out,
                                        const FastTemplateFields *fields,
                                        int width, int value)
{
    int reg;

    if (width == 8 && ft_modrm_reg_is_high8(fields)) {
        reg = ft_modrm_reg_high8_base_index(fields);
        if (reg >= GPR_NUM) {
            return false;
        }
        FT_LA_BSTRINS_D_EMIT(out, ft_gpr(reg), value, 15, 8);
        return true;
    }

    reg = ft_modrm_reg_index(fields);
    if (reg >= GPR_NUM) {
        return false;
    }
    switch (width) {
    case 64:
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
#ifdef QUICKTRANS_LATU
        if (value == ft_gpr(reg)) {
#else
        if (fields->modrm_mod == 3 &&
            fields->alu_form == FT_ALU_FORM_R_RM &&
            !ft_alu_uses_cf(fields->alu_op) && value == ft_gpr(reg)) {
#endif
            return true;
        }
#endif
        FT_LA_OR_EMIT(out, ft_gpr(reg), value, la_zero);
        return true;
    case 32:
        /* Removing this instruction is valid only when it is a pure
         * high-half clear; otherwise it also copies the result. */
        if (value == ft_gpr(reg) && ft_omit_gpr_zext32(fields)) {
            return true;
        }
        FT_LA_BSTRPICK_D_EMIT(out, ft_gpr(reg), value, 31, 0);
        return true;
    case 16:
        FT_LA_BSTRINS_D_EMIT(out, ft_gpr(reg), value, 15, 0);
        return true;
    case 8:
        FT_LA_BSTRINS_D_EMIT(out, ft_gpr(reg), value, 7, 0);
        return true;
    default:
        return false;
    }
}

static bool ft_emit_alu_imm(uint32_t **out, const FastTemplateFields *fields,
                            int width, int *imm_reg)
{
    uint32_t imm;

    switch (width) {
    case 64:
        ft_emit_li64(out, la_t1, (uint64_t)(int64_t)fields->imm);
        *imm_reg = la_t1;
        return true;
    case 32:
        if (!ft_emit_li32(out, la_t1, (uint32_t)fields->imm)) {
            return false;
        }
        *imm_reg = la_t1;
        return true;
    case 16:
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU_I386)
        /* X86SUB.H only observes the low 16 bits of the comparison input. */
        if (fields->alu_op == FT_ALU_CMP && (uint16_t)fields->imm >= 0xf800) {
            FT_LA_ADDI_W_EMIT(out, la_t1, la_zero, (int16_t)fields->imm);
            *imm_reg = la_t1;
            return true;
        }
#endif
        if (!ft_emit_li32(out, la_t1, (uint32_t)(uint16_t)fields->imm)) {
            return false;
        }
        *imm_reg = la_t1;
        return true;
    case 8:
        imm = (uint8_t)fields->imm;
        if (!ft_emit_li32(out, la_t1, imm)) {
            return false;
        }
        *imm_reg = la_t1;
        return true;
    default:
        return false;
    }
}

static bool ft_emit_alu_data(uint32_t **out, const FastTemplateFields *fields,
                             FastAluOp op, int width, int result,
                             int lhs, int rhs)
{
    uint32_t data_op = ft_alu_data_op(op, width);
    int flag_lhs = lhs;
    int flag_rhs = rhs;

    if (!ft_alu_writes_dst(op)) {
#ifdef CONFIG_SOFTMMU
        if (fields->pattern_inputs == FT_PATTERN_SAVE_REGS) {
            /* The immediately following Jcc has no intervening emitter. */
            FT_LA_OR_EMIT(out, la_a1, lhs, la_zero);
            FT_LA_OR_EMIT(out, la_a2, rhs, la_zero);
        } else if (fields->pattern_inputs) {
            ft_emit_pattern_addr(out);
            FT_LA_ST_D_EMIT(out, lhs, la_a0, 0);
            FT_LA_ST_D_EMIT(out, rhs, la_a0, 8);
        }
#endif
        return ft_emit_alu_flag(out, fields, op, width, lhs, rhs);
    }
    if (!data_op) {
        return false;
    }
    if (ft_alu_uses_cf(op)) {
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        /* Dead output flags do not need the old lhs; ADC/SBC still use CF. */
        if (!fields->skip_flags || fields->modrm_mod != 3 ||
            (width != 32 && width != 64) ||
            (fields->alu_form != FT_ALU_FORM_RM_R &&
             fields->alu_form != FT_ALU_FORM_R_RM)) {
#endif
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
            if (result == lhs &&
                (op != FT_ALU_SBB || !fields->skip_flags))
#elif defined(QUICKTRANS_LATU)
            if (op != FT_ALU_ADC || result == lhs)
#endif
            {
                flag_lhs = la_t3;
                FT_LA_OR_EMIT(out, flag_lhs, lhs, la_zero);
            }
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        }
#endif
        if (!fields->skip_flags &&
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
            result == rhs) {
#else
            (op == FT_ALU_SBB || (op == FT_ALU_ADC && result == rhs))) {
#endif
            FT_LA_OR_EMIT(out, la_t4, rhs, la_zero);
            flag_rhs = la_t4;
        }
        ft_emit_raw(out, ft_gpr3(data_op, result, lhs, rhs));
        if (!ft_emit_alu_flag(out, fields, op, width, flag_lhs,
                              flag_rhs)) {
            return false;
        }
        if (op == FT_ALU_SBB && !fields->skip_flags) {
            /* LoongArch X86SBC does not provide the x86 auxiliary flag. */
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
            FT_LA_XOR_EMIT(out, la_t3, flag_lhs, flag_rhs);
#else
            FT_LA_XOR_EMIT(out, la_t3, la_t3, la_t4);
#endif
            FT_LA_XOR_EMIT(out, la_t3, la_t3, result);
            FT_LA_ANDI_EMIT(out, la_t3, la_t3, 0x10);
            FT_LA_X86MTFLAG_EMIT(out, la_t3, AF_USEDEF_BIT);
        }
        return true;
    }
    if (!ft_emit_alu_flag(out, fields, op, width, lhs, rhs)) {
        return false;
    }
    ft_emit_raw(out, ft_gpr3(data_op, result, lhs, rhs));
#ifdef CONFIG_SOFTMMU
    if (fields->pattern_inputs == FT_PATTERN_SAVE_RESULT) {
        ft_emit_pattern_addr(out);
        FT_LA_ST_D_EMIT(out, result, la_a0, 0);
    }
#endif
    return true;
}

#ifdef QUICKTRANS_LATU_I386
static inline bool ft_i386_eax_mem_addsub(const FastTemplateFields *fields)
{
    return fields->alu_width == 32 &&
           (fields->alu_op == FT_ALU_ADD || fields->alu_op == FT_ALU_SUB) &&
           fields->modrm_reg == rax_index &&
           fields->addr32 && !fields->addr16 && fields->segment < 0 &&
           fields->modrm_mod == 0 && fields->modrm_rm != rax_index &&
           fields->modrm_rm != 4 && fields->modrm_rm != 5 &&
           !fields->disp && !fields->prefix0 && !fields->prefix2 &&
           !fields->instptn_skip && !fields->pattern_inputs;
}

/* Each instruction loads its source and commits zero-extended EAX. Use
 * t1 for the unchanged flat address and t2 for the low-word accumulator. */
static bool ft_emit_i386_eax_mem_addsub(uint32_t **out,
                                      const FastTemplateFields *fields)
{
    int dst = ft_gpr(rax_index);
    int lhs = la_t2;

    if (fields->pattern_inputs == FT_PATTERN_I386_EAX_LOAD_FIRST) {
        int base = ft_modrm_rm_index(fields);

        lhs = dst;
        FT_LA_BSTRPICK_D_EMIT(out, la_t1, ft_gpr(base), 31, 0);
    }
    FT_LA_LD_W_EMIT(out, la_t0, la_t1, 0);
    if (!ft_emit_alu_flag(out, fields, fields->alu_op, 32, lhs, la_t0)) {
        return false;
    }
    ft_emit_raw(out, ft_gpr3(ft_alu_data_op(fields->alu_op, 64),
                             la_t2, lhs, la_t0));
    FT_LA_BSTRPICK_D_EMIT(out, dst, la_t2, 31, 0);
    return true;
}
#endif

static uint32_t ft_locked_alu_opcode(FastAluOp op, int width)
{
    if (op == FT_ALU_ADD || op == FT_ALU_ADC || op == FT_ALU_SUB ||
        op == FT_ALU_SBB) {
        return width == 64 ? FT_LA_OPCODE_AMADD_DB_D :
               width == 32 ? FT_LA_OPCODE_AMADD_DB_W :
               width == 16 ? FT_LA_OPCODE_AMADD_DB_H :
               width == 8 ? FT_LA_OPCODE_AMADD_DB_B : 0;
    }
    if (width != 32 && width != 64) {
        return 0;
    }
    switch (op) {
    case FT_ALU_AND:
        return width == 64 ? FT_LA_OPCODE_AMAND_DB_D :
                             FT_LA_OPCODE_AMAND_DB_W;
    case FT_ALU_OR:
        return width == 64 ? FT_LA_OPCODE_AMOR_DB_D :
                             FT_LA_OPCODE_AMOR_DB_W;
    case FT_ALU_XOR:
        return width == 64 ? FT_LA_OPCODE_AMXOR_DB_D :
                             FT_LA_OPCODE_AMXOR_DB_W;
    default:
        return 0;
    }
}

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
#if defined(__linux__) && defined(__loongarch__)
#include <asm/hwcap.h>
#include "elf.h"
#endif

static bool ft_can_store_private_lock_width(unsigned width)
{
    if (width == 8) {
        return true;
    }
#if defined(HWCAP_LOONGARCH_UAL)
    /* The guest address can be odd. Keep the atomic path without host UAL. */
    return (qemu_getauxval(AT_HWCAP) & HWCAP_LOONGARCH_UAL) != 0;
#else
    return false;
#endif
}

/* Keep this emitter out of the common LOCK translation path. */
static __attribute__((noinline)) bool
ft_emit_locked_small_logic_zero(uint32_t **out,
                                const FastTemplateFields *fields, int addr)
{
    uint32_t atomic_op;
    int old = addr == la_t0 ? la_t3 : la_t0;

    /* Preserve the original read and perform a same-width atomic write. */
    if (fields->alu_width == 8) {
        FT_LA_LD_BU_EMIT(out, old, addr, 0);
        atomic_op = fields->alu_op == FT_ALU_AND ? FT_LA_OPCODE_AMSWAP_DB_B :
                                                   FT_LA_OPCODE_AMADD_DB_B;
    } else {
        FT_LA_LD_HU_EMIT(out, old, addr, 0);
        atomic_op = fields->alu_op == FT_ALU_AND ? FT_LA_OPCODE_AMSWAP_DB_H :
                                                   FT_LA_OPCODE_AMADD_DB_H;
    }
    ft_emit_atomic_op(out, fields, atomic_op, old, la_zero, addr);
    return ft_emit_alu_flag(out, fields, fields->alu_op,
                            fields->alu_width, old, la_zero);
}
#endif

static bool ft_emit_locked_alu(uint32_t **out,
                               const FastTemplateFields *fields,
                               target_ulong pc)
{
    uint32_t atomic_op = ft_locked_alu_opcode(fields->alu_op,
                                               fields->alu_width);
    bool small_logic = fields->alu_width < 32 &&
                       (fields->alu_op == FT_ALU_AND ||
                        fields->alu_op == FT_ALU_OR ||
                        fields->alu_op == FT_ALU_XOR);
    int addr;
    int rhs;
    int value;
    int old;

    if ((!atomic_op && !small_logic) || fields->modrm_mod == 3 ||
        (fields->alu_form != FT_ALU_FORM_RM_R &&
         fields->alu_form != FT_ALU_FORM_RM_IMM) ||
        !ft_emit_rmw_addr(out, fields, pc, &addr, la_t4)) {
        return false;
    }
    ft_preserve_cmpxchg_addr(out, &addr);
    if (fields->alu_form == FT_ALU_FORM_RM_R) {
        if (!ft_emit_alu_modrm_reg_value(out, fields, fields->alu_width,
                                         la_t1, &rhs)) {
            return false;
        }
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    } else if (small_logic && fields->imm == 0) {
        return ft_emit_locked_small_logic_zero(out, fields, addr);
#endif
    } else if (!ft_emit_alu_imm(out, fields, fields->alu_width, &rhs)) {
        return false;
    }

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    if (fields->atomic_no_barrier) {
        int width = fields->alu_width;
        FastAluOp op = fields->alu_op;
        const int lhs = la_a0, result = la_a1;
        if (op == FT_ALU_ADD) {
            FT_LA_DBAR_EMIT(out, 0);
        }
        ft_serial_lock_load(out, width, lhs, addr);
        ft_emit_raw(out, ft_gpr3(ft_alu_data_op(op, width), result, lhs, rhs));
        ft_serial_lock_store(out, width, result, addr);
        if (op == FT_ALU_ADD) {
            FT_LA_DBAR_EMIT(out, 0);
        }
        if (!ft_emit_alu_flag(out, fields, op, width, lhs, rhs)) {
            return false;
        }
        if (op == FT_ALU_SBB && !fields->skip_flags) {
            FT_LA_XOR_EMIT(out, la_t4, lhs, rhs);
            FT_LA_XOR_EMIT(out, la_t4, la_t4, result);
            FT_LA_ANDI_EMIT(out, la_t4, la_t4, 0x10);
            FT_LA_X86MTFLAG_EMIT(out, la_t4, AF_USEDEF_BIT);
        }
        return true;
    }
    if (fields->alu_op != FT_ALU_ADD) {
        FastAluOp op = fields->alu_op;
        int width = fields->alu_width;
        enum FtLockUpdate update = op == FT_ALU_AND ? FT_LOCK_AND :
            op == FT_ALU_OR ? FT_LOCK_OR : op == FT_ALU_XOR ? FT_LOCK_XOR : FT_LOCK_ADD;
        FT_LA_OR_EMIT(out, la_t4, addr, la_zero);
        FT_LA_OR_EMIT(out, la_t1, rhs, la_zero);
        if (op == FT_ALU_ADC || op == FT_ALU_SBB) {
            ft_emit_raw(out, ft_gpr3(ft_alu_data_op(op, width), la_t2, la_zero, la_t1));
        } else if (op == FT_ALU_SUB) {
            FT_LA_SUB_D_EMIT(out, la_t2, la_zero, la_t1);
        } else {
            FT_LA_OR_EMIT(out, la_t2, la_t1, la_zero);
        }
        ft_emit_lock_update(out, fields, width, update);
        if (op == FT_ALU_SBB && !fields->skip_flags) {
            ft_emit_raw(out, ft_gpr3(ft_alu_data_op(op, width), la_t2, la_t3, la_t1));
        }
        ft_emit_alu_flag(out, fields, op, width, la_t3, la_t1);
        if (op == FT_ALU_SBB && !fields->skip_flags) {
            FT_LA_XOR_EMIT(out, la_t2, la_t2, la_t3);
            FT_LA_XOR_EMIT(out, la_t2, la_t2, la_t1);
            FT_LA_ANDI_EMIT(out, la_t2, la_t2, 0x10);
            FT_LA_X86MTFLAG_EMIT(out, la_t2, AF_USEDEF_BIT);
        }
        return true;
    }
#endif
    if (small_logic) {
        FastBranchLabel retry = { 0 };
        FastBranchLabel done = { 0 };
        FastBranchFixup retry_fixup;
        FastBranchFixup done_fixup;
        uint32_t data_op = ft_alu_data_op(fields->alu_op,
                                          fields->alu_width);
        int desired = la_t2;
        int expected;

        old = addr == la_t0 ? la_t3 : la_t0;
        expected = old == la_t3 ? la_t4 : la_t3;
        if (fields->alu_width == 8) {
            FT_LA_LD_BU_EMIT(out, old, addr, 0);
        } else {
            FT_LA_LD_HU_EMIT(out, old, addr, 0);
        }
        ft_bind_branch_label(&retry, *out);
        ft_emit_raw(out, ft_gpr3(data_op, desired, old, rhs));
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        /* Mapping shared memory or starting a thread invalidates this TB.
         * Commit the flags after the memory store. */
        if (fields->atomic_no_barrier && fields->alu_op == FT_ALU_AND &&
            fields->alu_form == FT_ALU_FORM_RM_R &&
            ft_can_store_private_lock_width(fields->alu_width)) {
            if (fields->alu_width == 8) {
                FT_LA_ST_B_EMIT(out, desired, addr, 0);
            } else {
                FT_LA_ST_H_EMIT(out, desired, addr, 0);
            }
            return ft_emit_alu_flag(out, fields, fields->alu_op,
                                    fields->alu_width, old, rhs);
        }
#endif
        FT_LA_OR_EMIT(out, expected, old, la_zero);
        ft_emit_atomic_op(out, fields,
                              fields->alu_width == 8 ? FT_LA_OPCODE_AMCAS_DB_B : FT_LA_OPCODE_AMCAS_DB_H,
                              expected, desired, addr);
        ft_emit_zero_extend_atomic_old(out, expected, fields->alu_width);
        ft_emit_branch_placeholder(out, &done_fixup, FT_BRANCH_BEQ,
                                   expected, old, &done);
        FT_LA_OR_EMIT(out, old, expected, la_zero);
        ft_emit_branch_placeholder(out, &retry_fixup, FT_BRANCH_B,
                                   0, 0, &retry);
        ft_bind_branch_label(&done, *out);
        ft_resolve_branch_fixup(&done_fixup);
        ft_resolve_branch_fixup(&retry_fixup);
        return ft_emit_alu_flag(out, fields, fields->alu_op,
                                fields->alu_width, old, rhs);
    }

    value = rhs;
    if (fields->alu_op == FT_ALU_SUB) {
        value = la_t2;
        FT_LA_SUB_D_EMIT(out, value, la_zero, rhs);
    } else if (fields->alu_op == FT_ALU_ADC ||
               fields->alu_op == FT_ALU_SBB) {
        value = la_t2;
        ft_emit_raw(out,
                    ft_gpr3(ft_alu_data_op(fields->alu_op,
                                           fields->alu_width),
                            value, la_zero, rhs));
    }
    old = addr == la_t0 ? la_t3 : la_t0;
    ft_emit_atomic_op(out, fields, atomic_op, old, value, addr);
    if (fields->alu_op == FT_ALU_SBB && !fields->skip_flags) {
        uint32_t add_op = fields->alu_width == 64 ?
                          FT_LA_OPCODE_ADD_D : FT_LA_OPCODE_ADD_W;

        ft_emit_raw(out, ft_gpr3(add_op, la_t2, old, value));
        if (!ft_emit_alu_flag(out, fields, fields->alu_op,
                              fields->alu_width, old, rhs)) {
            return false;
        }
        FT_LA_XOR_EMIT(out, la_t4, old, rhs);
        FT_LA_XOR_EMIT(out, la_t4, la_t4, la_t2);
        FT_LA_ANDI_EMIT(out, la_t4, la_t4, 0x10);
        FT_LA_X86MTFLAG_EMIT(out, la_t4, AF_USEDEF_BIT);
        return true;
    }
    return ft_emit_alu_flag(out, fields, fields->alu_op,
                            fields->alu_width, old, rhs);
}

/* Logical immediates can also perform the 32-bit destination zero-extension.
 * Use this only when the existing flag analysis has discarded all flags. */
static bool ft_emit_and_imm_reg(uint32_t **out,
                                const FastTemplateFields *fields)
{
#ifdef CONFIG_SOFTMMU
    if (fields->pattern_inputs == FT_PATTERN_SAVE_RESULT) return false;
#endif
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
    int width = fields->alu_width;
    int dst;
    uint64_t mask;
    uint64_t inverse;

    if (fields->alu_op != FT_ALU_AND || !fields->skip_flags ||
        fields->prefix0 == dt_X86_PREFIX_LOCK ||
        (width != 32 && width != 64
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
         && width != 16
#endif
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
         && width != 8
#endif
        )) {
        return false;
    }
    if (fields->alu_form == FT_ALU_FORM_ACC_IMM) {
        dst = rax_index;
    } else if (fields->alu_form == FT_ALU_FORM_RM_IMM &&
               fields->modrm_mod == 3) {
        dst = ft_modrm_rm_index(fields);
    } else {
        return false;
    }
    if (dst >= GPR_NUM) {
        return false;
    }
#ifdef QUICKTRANS_LATU_I386
    /* A low-byte AND can clear an end of the byte in place. */
    if (width == 8) {
        unsigned mask8 = (uint8_t)fields->imm;
        unsigned clear = mask8 ^ 0xff;

        if (dst >= 4 || !clear) {
            return false;
        }
        if ((mask8 & (mask8 + 1)) == 0) {
            FT_LA_BSTRINS_D_EMIT(out, ft_gpr(dst), la_zero, 7,
                                __builtin_ctz(clear));
            return true;
        }
        if ((clear & (clear + 1)) == 0) {
            FT_LA_BSTRINS_D_EMIT(out, ft_gpr(dst), la_zero,
                                __builtin_ctz(mask8) - 1, 0);
            return true;
        }
        FT_LA_ANDI_EMIT(out, la_t2, ft_gpr(dst), mask8);
        FT_LA_BSTRINS_D_EMIT(out, ft_gpr(dst), la_t2, 7, 0);
        return true;
    }
#endif
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU_I386)
    if (width == 8) {
        unsigned int mask8 = (uint8_t)fields->imm;
        unsigned int clear = mask8 ^ UINT8_MAX;

        if (!mask8) {
            if (dst >= 4) {
                return false;
            }
            FT_LA_BSTRINS_D_EMIT(out, ft_gpr(dst), la_zero, 7, 0);
            return true;
        }
        if (!clear || (fields->alu_form == FT_ALU_FORM_RM_IMM &&
                       ft_modrm_rm_is_high8(fields))) {
            return false;
        }

        /* A run of low one bits determines either end, as in the old path. */
        bool clear_low = mask8 & 0x80;
        unsigned int run = clear_low ? clear : mask8;

        if ((run & (run + 1)) != 0) {
            return false;
        }

        int pos = __builtin_ctz(run + 1);
        FT_LA_BSTRINS_D_EMIT(out, ft_gpr(dst), la_zero,
                            clear_low ? pos - 1 : 7, clear_low ? 0 : pos);
        return true;
    }
#endif
    dst = ft_gpr(dst);
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    if (width == 16) {
        mask = (uint16_t)fields->imm;
        if (mask == 0xffff) {
#ifndef QUICKTRANS_LATU_I386
            /* The result is already in the low word. Let the ordinary
             * emitter retain a cacheable no-op for this guest PC. */
            return fields->kind == FT_GRP1_RM16_IMM8 && fields->prefix0 == 0 &&
                   fields->segment < 0 && !fields->instptn_skip &&
                   fields->pattern_inputs == FT_PATTERN_NONE;
#else
            return false;
#endif
        }
        if ((mask & (mask + 1)) == 0) {
            FT_LA_BSTRINS_D_EMIT(out, dst, la_zero, 15,
                                mask ? 64 - __builtin_clzll(mask) : 0);
            return true;
        }
        if (mask <= 0xfff) {
            FT_LA_ANDI_EMIT(out, la_t2, dst, mask);
            FT_LA_BSTRINS_D_EMIT(out, dst, la_t2, 15, 0);
            return true;
        }
        return false;
    }
#endif
    mask = width == 32 ? (uint32_t)fields->imm : (uint64_t)fields->imm;
    if (mask <= 0xfff) {
        FT_LA_ANDI_EMIT(out, dst, dst, mask);
        return true;
    }
    if (mask == UINT64_MAX) {
        /* Keep the ordinary nonempty emission contract for AND r64,-1. */
        return false;
    }
    if ((mask & (mask + 1)) == 0) {
#if defined(QUICKTRANS_LATU_I386) && !defined(CONFIG_SOFTMMU)
        /* A 32-bit write clears the high half unless the existing analysis
         * proves that the high half will not be observed. */
        if (mask == UINT32_MAX && fields->kind == FT_GRP1_RM32_IMM8 &&
            fields->prefix0 == 0 && fields->segment < 0 &&
            !fields->instptn_skip && fields->pattern_inputs == FT_PATTERN_NONE &&
            ft_omit_gpr_zext32(fields)) {
            return true;
        }
#endif
        FT_LA_BSTRPICK_D_EMIT(out, dst, dst,
                             63 - __builtin_clzll(mask), 0);
        return true;
    }
    inverse = ~mask;
    if (width == 32) {
        inverse &= UINT32_MAX;
    }
    if ((inverse & (inverse + 1)) == 0) {
        FT_LA_BSTRINS_D_EMIT(out, dst, la_zero,
                            __builtin_ctzll(mask) - 1, 0);
        if (width == 32) {
            FT_LA_BSTRPICK_D_EMIT(out, dst, dst, 31, 0);
        }
        return true;
    }
#else
    (void)out;
    (void)fields;
#endif
    return false;
}

/* Keep the existing flag computation whenever any flag is live. */
static bool ft_emit_logic_imm_reg(uint32_t **out,
                              const FastTemplateFields *fields)
{
#ifdef CONFIG_SOFTMMU
    if (fields->pattern_inputs == FT_PATTERN_SAVE_RESULT) return false;
#endif
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
    int width = fields->alu_width;
    int dst;
    uint64_t imm = width == 32 ? (uint32_t)fields->imm :
                                 (uint64_t)fields->imm;

    if (!fields->skip_flags || (width != 32 && width != 64
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        && width != 16
#endif
        ) ||
        imm > 0xfff) {
#ifdef QUICKTRANS_LATU_I386
        if (fields->skip_flags && width == 32 && imm == UINT32_MAX &&
            fields->alu_op == FT_ALU_OR && fields->alu_form == FT_ALU_FORM_RM_IMM &&
            fields->modrm_mod == 3 && ft_omit_gpr_zext32(fields)) {
            int reg = ft_modrm_rm_index(fields);

            if (reg < GPR_NUM) {
                FT_LA_ADDI_D_EMIT(out, ft_gpr(reg), la_zero, -1);
                return true;
            }
        }
#endif
        return false;
    }
    if (fields->alu_form == FT_ALU_FORM_ACC_IMM) {
        dst = rax_index;
    } else if (fields->alu_form == FT_ALU_FORM_RM_IMM &&
               fields->modrm_mod == 3) {
        dst = ft_modrm_rm_index(fields);
    } else {
        return false;
    }
    if (dst >= GPR_NUM) {
        return false;
    }
    dst = ft_gpr(dst);
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    if (width == 32 && imm == 0) {
        FT_LA_BSTRPICK_D_EMIT(out, dst, dst, 31, 0);
        return true;
    }
#endif
    if (fields->alu_op == FT_ALU_OR) {
        FT_LA_ORI_EMIT(out, dst, dst, imm);
    } else {
        FT_LA_XORI_EMIT(out, dst, dst, imm);
    }
    if (width == 32 && !ft_omit_gpr_zext32(fields)) {
        FT_LA_BSTRPICK_D_EMIT(out, dst, dst, 31, 0);
    }
    return true;
#else
    (void)out;
    (void)fields;
    return false;
#endif
}

/* Register immediates need no temporary when flags are already dead. */
static bool ft_emit_addsub_imm_reg(uint32_t **out,
                                  const FastTemplateFields *fields)
{
#ifdef CONFIG_SOFTMMU
    if (fields->pattern_inputs == FT_PATTERN_SAVE_RESULT) return false;
#endif
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
    int width = fields->alu_width;
    int dst;
    int64_t addend;

    if (!fields->skip_flags || (width != 32 && width != 64
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        && width != 16
#endif
        )) {
        return false;
    }
    if (fields->alu_form == FT_ALU_FORM_ACC_IMM) {
        dst = rax_index;
    } else if (fields->alu_form == FT_ALU_FORM_RM_IMM &&
               fields->modrm_mod == 3) {
        dst = ft_modrm_rm_index(fields);
    } else {
        return false;
    }
    addend = fields->alu_op == FT_ALU_ADD ? fields->imm :
                                            -(int64_t)fields->imm;
    if (dst >= GPR_NUM || !ft_fits_simm12(addend)) {
        return false;
    }
    dst = ft_gpr(dst);
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    if (width == 16) {
        FT_LA_ADDI_W_EMIT(out, la_t2, dst, addend);
        FT_LA_BSTRINS_D_EMIT(out, dst, la_t2, 15, 0);
        return true;
    }
    if (width == 32 && addend == 0) {
        FT_LA_BSTRPICK_D_EMIT(out, dst, dst, 31, 0);
        return true;
    }
#endif
    if (width == 64) {
        FT_LA_ADDI_D_EMIT(out, dst, dst, addend);
    } else {
        FT_LA_ADDI_W_EMIT(out, dst, dst, addend);
        if (!ft_omit_gpr_zext32(fields)) {
            FT_LA_BSTRPICK_D_EMIT(out, dst, dst, 31, 0);
        }
    }
    return true;
#else
    (void)out;
    (void)fields;
    return false;
#endif
}

#if defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
/* Choose a single immediate instruction when the result flags are dead. */
static uint32_t ft_alu_mem_imm_opcode(const FastTemplateFields *fields,
                                      int64_t *imm)
{
    int width = fields->alu_width;

    *imm = fields->imm;
    if (!fields->skip_flags || fields->alu_form != FT_ALU_FORM_RM_IMM) {
        return 0;
    }
    switch (fields->alu_op) {
    case FT_ALU_SUB:
        *imm = -*imm;
        /* fall through */
    case FT_ALU_ADD:
        return ft_fits_simm12(*imm) ?
               (width == 64 ? FT_LA_OPCODE_ADDI_D : FT_LA_OPCODE_ADDI_W) : 0;
    case FT_ALU_AND:
    case FT_ALU_OR:
    case FT_ALU_XOR:
        if (width < 64) {
            *imm &= (UINT64_C(1) << width) - 1;
        }
        if ((uint64_t)*imm > 0xfff) {
            return 0;
        }
        return fields->alu_op == FT_ALU_AND ? FT_LA_OPCODE_ANDI :
               fields->alu_op == FT_ALU_OR ? FT_LA_OPCODE_ORI : FT_LA_OPCODE_XORI;
    default:
        return 0;
    }
}

/* Commit flags only after the memory destination has been written.
 * A store fault must retain the input CF for signal return and retry.
 * Keep the address and both inputs live instead of recalculating an address
 * that can overwrite the flag operands in t0/t1. */
static bool ft_emit_memory_alu(uint32_t **out,
                               const FastTemplateFields *fields,
                               target_ulong pc)
{
    int addr, rhs, offset;
    int width = fields->alu_width;
    uint32_t data_op = ft_alu_data_op(fields->alu_op, width);

    if (!ft_emit_rip_or_mem_addr(out, fields, pc, &addr)) {
        return false;
    }
    offset = ft_mem_access_offset(fields, addr);
    ft_preserve_cmpxchg_addr(out, &addr);
    switch (width) {
    case 8: FT_LA_LD_BU_EMIT(out, la_t3, addr, offset); break;
    case 16: FT_LA_LD_HU_EMIT(out, la_t3, addr, offset); break;
    case 32: FT_LA_LD_WU_EMIT(out, la_t3, addr, offset); break;
    case 64: FT_LA_LD_D_EMIT(out, la_t3, addr, offset); break;
    default: return false;
    }
#ifdef CONFIG_SOFTMMU
    int64_t imm;
    uint32_t imm_op = ft_alu_mem_imm_opcode(fields, &imm);

    if (imm_op) {
        ft_emit_raw(out, ft_gpr3_imm12(imm_op, la_t2, la_t3, imm));
        rhs = la_zero; /* No flag instruction consumes this operand. */
    } else
#endif
    {
        if (fields->alu_form == FT_ALU_FORM_RM_R) {
            if (!ft_emit_alu_modrm_reg_value(out, fields, width, la_t1, &rhs)) {
                return false;
            }
        } else if (!ft_emit_alu_imm(out, fields, width, &rhs)) {
            return false;
        }
        ft_emit_raw(out, ft_gpr3(data_op, la_t2, la_t3, rhs));
    }
    switch (width) {
    case 8: FT_LA_ST_B_EMIT(out, la_t2, addr, offset); break;
    case 16: FT_LA_ST_H_EMIT(out, la_t2, addr, offset); break;
    case 32: FT_LA_ST_W_EMIT(out, la_t2, addr, offset); break;
    case 64: FT_LA_ST_D_EMIT(out, la_t2, addr, offset); break;
    }
    if (!ft_emit_alu_flag(out, fields, fields->alu_op, width, la_t3, rhs)) {
        return false;
    }
    if (fields->alu_op == FT_ALU_SBB && !fields->skip_flags) {
        FT_LA_XOR_EMIT(out, la_t3, la_t3, rhs);
        FT_LA_XOR_EMIT(out, la_t3, la_t3, la_t2);
        FT_LA_ANDI_EMIT(out, la_t3, la_t3, 0x10);
        FT_LA_X86MTFLAG_EMIT(out, la_t3, AF_USEDEF_BIT);
    }
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    if (fields->pattern_inputs == FT_PATTERN_SAVE_RESULT) {
        ft_emit_pattern_addr(out);
        FT_LA_ST_D_EMIT(out, la_t2, la_a0, 0);
    }
#endif
    return true;
}
#endif

static bool ft_emit_alu_template(uint32_t **out,
                                 const FastTemplateFields *fields,
                                 target_ulong pc)
{
    FastAluOp op = fields->alu_op;
    int width = fields->alu_width;
    int lhs;
    int rhs;
    int result;

    if (op == FT_ALU_NONE || fields->alu_form == FT_ALU_FORM_NONE) {
        return false;
    }
    if (fields->prefix0 == dt_X86_PREFIX_LOCK) {
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (option_aot && fields->atomic_no_barrier) {
            return fields->modrm_mod != 3 &&
                   (fields->alu_form == FT_ALU_FORM_RM_R ||
                    fields->alu_form == FT_ALU_FORM_RM_IMM) &&
                   ft_emit_memory_alu(out, fields, pc);
        }
#endif
        return ft_emit_locked_alu(out, fields, pc);
    }
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    bool memory_destination = fields->modrm_mod != 3 && ft_alu_writes_dst(op) &&
                              (fields->alu_form == FT_ALU_FORM_RM_R ||
                               fields->alu_form == FT_ALU_FORM_RM_IMM);
    bool needs_flags = !fields->skip_flags || ft_alu_uses_cf(op);
    bool ordinary_immediate = fields->alu_form == FT_ALU_FORM_RM_IMM &&
                              !(ft_rip_relative_mem(fields) &&
                                ((pc + fields->size + fields->disp) & (width / 8 - 1)));
    if (memory_destination && (needs_flags || ordinary_immediate) &&
        (!fields->pattern_inputs || fields->pattern_inputs == FT_PATTERN_SAVE_RESULT)) {
        return ft_emit_memory_alu(out, fields, pc);
    }
#elif defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    if (ft_alu_uses_cf(op) && fields->modrm_mod != 3 &&
        (fields->alu_form == FT_ALU_FORM_RM_R ||
         fields->alu_form == FT_ALU_FORM_RM_IMM)) {
        return ft_emit_memory_alu(out, fields, pc);
    }
#endif
    switch (fields->alu_form) {
    case FT_ALU_FORM_RM_R:
        if (!ft_emit_alu_load_rm(out, fields, pc, width, &lhs) ||
            !ft_emit_alu_modrm_reg_value(out, fields, width, la_t1, &rhs)) {
            return false;
        }
        result = fields->modrm_mod == 3 && width >= 32 ?
                 lhs : la_t2;
        if (!ft_emit_alu_data(out, fields, op, width, result, lhs, rhs)) {
            return false;
        }
        if (ft_alu_writes_dst(op)) {
            if (!ft_emit_alu_store_rm(out, fields, pc, width, result)) {
                return false;
            }
        }
        return true;

    case FT_ALU_FORM_R_RM:
#ifdef QUICKTRANS_LATU_I386
        if (fields->pattern_inputs == FT_PATTERN_I386_EAX_LOAD_FIRST ||
            fields->pattern_inputs == FT_PATTERN_I386_EAX_LOAD_NEXT) {
            return ft_emit_i386_eax_mem_addsub(out, fields);
        }
#endif
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if ((op == FT_ALU_AND
#ifdef QUICKTRANS_LATU_I386
             || ((op == FT_ALU_OR || op == FT_ALU_XOR) &&
                 ft_omit_gpr_zext32(fields))
#endif
             ) && width == 32 && fields->modrm_mod != 3) {
            /* AND clears high bits. OR and XOR preserve a zero high half
             * after a preceding 32-bit logical load wrote this register. */
            if (ft_rex_w(fields) ||
                !ft_emit_load_rm32_zext(out, fields, pc, la_t0) ||
                !ft_emit_alu_modrm_reg_value(out, fields, width, la_t1, &lhs)) {
                return false;
            }
            return ft_emit_alu_data(out, fields, op, width, lhs, lhs, la_t0);
        }
#endif
        if (!ft_emit_alu_load_rm(out, fields, pc, width, &rhs) ||
            !ft_emit_alu_modrm_reg_value(out, fields, width, la_t1, &lhs)) {
            return false;
        }
        result = width >= 32 && !ft_modrm_reg_is_high8(fields) ?
                 lhs : la_t2;
        if (!ft_emit_alu_data(out, fields, op, width, result, lhs, rhs)) {
            return false;
        }
        if (ft_alu_writes_dst(op)) {
            if (!ft_emit_alu_store_modrm_reg(out, fields, width, result)) {
                return false;
            }
        }
        return true;

    case FT_ALU_FORM_RM_IMM:
#ifdef QUICKTRANS_LATU_I386
        if (width == 16 && fields->modrm_mod != 3 &&
            (op == FT_ALU_OR || op == FT_ALU_XOR)) {
            uint16_t imm = fields->imm;
            int addr, data, offset;

            if (!ft_emit_rip_or_mem_addr(out, fields, pc, &addr)) {
                return false;
            }
            offset = ft_mem_access_offset(fields, addr);
            data = addr == la_t0 ? la_t1 : la_t0;
            FT_LA_LD_H_EMIT(out, data, addr, offset);
            if (imm > 0xfff) {
                int mask = ft_scratch_avoid3(addr, data, -1);
                if (!ft_emit_li32(out, mask, imm)) {
                    return false;
                }
                ft_emit_raw(out, ft_gpr3(ft_alu_data_op(op, width),
                                          data, data, mask));
            } else if (imm) {
                ft_emit_raw(out, ft_gpr3_imm12(op == FT_ALU_OR ?
                              FT_LA_OPCODE_ORI : FT_LA_OPCODE_XORI,
                              data, data, imm));
            }
            FT_LA_ST_H_EMIT(out, data, addr, offset);
            /* A write fault must leave the original flags visible. */
            return ft_emit_alu_flag(out, fields, op, width, data, la_zero);
        }
        if (op == FT_ALU_AND && width == 32 && fields->modrm_mod != 3 &&
            (uint32_t)fields->imm == UINT32_MAX) {
            int addr;
            int data;
            int offset;

            if (!ft_emit_rip_or_mem_addr(out, fields, pc, &addr)) {
                return false;
            }
            offset = ft_mem_access_offset(fields, addr);
            data = addr == la_t0 ? la_t1 : la_t0;
            FT_LA_LD_WU_EMIT(out, data, addr, offset);
            /* An identity AND still writes memory. Commit flags afterwards. */
            FT_LA_ST_W_EMIT(out, data, addr, offset);
            return ft_emit_alu_flag(out, fields, op, width, data, data);
        }
#endif
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (fields->modrm_mod != 3) {
#ifndef QUICKTRANS_LATU_I386
            if (op == FT_ALU_AND &&
                ((width == 32 && (uint32_t)fields->imm == UINT32_MAX) ||
                 (width == 16 && (uint16_t)fields->imm == UINT16_MAX)) &&
                !ft_rip_relative_mem(fields)) {
                int addr;
                int data;
                int offset;

                if (!ft_emit_rip_or_mem_addr(out, fields, pc, &addr)) {
                    return false;
                }
                offset = ft_mem_access_offset(fields, addr);
                data = addr == la_t0 ? la_t1 : la_t0;
                /* Keep the store even when the value is unchanged. */
                if (width == 16) {
                    FT_LA_LD_HU_EMIT(out, data, addr, offset);
                    FT_LA_ST_H_EMIT(out, data, addr, offset);
                } else {
                    FT_LA_LD_WU_EMIT(out, data, addr, offset);
                    FT_LA_ST_W_EMIT(out, data, addr, offset);
                }
                /* Commit flags only after the store succeeds. */
                return ft_emit_alu_flag(out, fields, op, width, data, data);
            }
#endif
            int64_t imm;
            uint32_t imm_op = ft_alu_mem_imm_opcode(fields, &imm);

            if (imm_op) {
                if (!ft_emit_alu_load_rm(out, fields, pc, width, &lhs)) {
                    return false;
                }
                ft_emit_raw(out, ft_gpr3_imm12(imm_op, la_t2, lhs, imm));
                return ft_emit_alu_store_rm(out, fields, pc, width, la_t2);
            }
        }
#endif

#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        if ((op == FT_ALU_OR || op == FT_ALU_XOR) &&
            ft_emit_logic_imm_reg(out, fields)) {
            return true;
        }
#endif
        if (op == FT_ALU_AND && ft_emit_and_imm_reg(out, fields)) {
            return true;
        }
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        if ((op == FT_ALU_ADD || op == FT_ALU_SUB) &&
            ft_emit_addsub_imm_reg(out, fields)) {
            return true;
        }
#else
        if (fields->skip_flags && width == 64 && fields->modrm_mod == 3 &&
            (op == FT_ALU_ADD || op == FT_ALU_SUB)) {
            int64_t addend = op == FT_ALU_ADD ? fields->imm :
                                               -(int64_t)fields->imm;
            int dst = ft_modrm_rm_index(fields);

            if (dst < GPR_NUM && ft_fits_simm12(addend)) {
                FT_LA_ADDI_D_EMIT(out, ft_gpr(dst), ft_gpr(dst), addend);
                return true;
            }
        }
#endif
        if (!ft_emit_alu_load_rm(out, fields, pc, width, &lhs) ||
            !ft_emit_alu_imm(out, fields, width, &rhs)) {
            return false;
        }
        result = fields->modrm_mod == 3 && width >= 32 ?
                 lhs : la_t2;
        if (!ft_emit_alu_data(out, fields, op, width, result, lhs, rhs)) {
            return false;
        }
        if (ft_alu_writes_dst(op)) {
            if (!ft_emit_alu_store_rm(out, fields, pc, width, result)) {
                return false;
            }
        }
        return true;

    case FT_ALU_FORM_ACC_IMM:
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        if ((op == FT_ALU_OR || op == FT_ALU_XOR) &&
            ft_emit_logic_imm_reg(out, fields)) {
            return true;
        }
#endif
#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
        if ((op == FT_ALU_ADD || op == FT_ALU_SUB) &&
            ft_emit_addsub_imm_reg(out, fields)) {
            return true;
        }
#endif
        if (op == FT_ALU_AND && ft_emit_and_imm_reg(out, fields)) {
            return true;
        }
        if (!ft_emit_alu_imm(out, fields, width, &rhs)) {
            return false;
        }
        if (width == 8) {
#ifdef QUICKTRANS_LATU
            lhs = ft_gpr(rax_index);
#else
            FT_LA_BSTRPICK_D_EMIT(out, la_t0, ft_gpr(rax_index), 7, 0);
            lhs = la_t0;
#endif
            result = la_t2;
        } else if (width == 16) {
#ifdef QUICKTRANS_LATU
            lhs = ft_gpr(rax_index);
#else
            FT_LA_BSTRPICK_D_EMIT(out, la_t0, ft_gpr(rax_index), 15, 0);
            lhs = la_t0;
#endif
            result = la_t2;
        } else {
            lhs = ft_gpr(rax_index);
            result = ft_gpr(rax_index);
        }
        if (!ft_emit_alu_data(out, fields, op, width, result, lhs, rhs)) {
            return false;
        }
        if (!ft_alu_writes_dst(op)) {
            return true;
        }
        if (width == 8) {
            FT_LA_BSTRINS_D_EMIT(out, ft_gpr(rax_index), result, 7, 0);
        } else if (width == 16) {
            FT_LA_BSTRINS_D_EMIT(out, ft_gpr(rax_index), result, 15, 0);
        } else if (width == 32 && !ft_omit_gpr_zext32(fields)) {
            FT_LA_BSTRPICK_D_EMIT(out, ft_gpr(rax_index),
                                     ft_gpr(rax_index), 31, 0);
        }
        return true;

    default:
        return false;
    }
}
