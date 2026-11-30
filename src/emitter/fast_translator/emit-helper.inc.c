/*
 * SPDX-FileCopyrightText: 2026 LATX Project Authors
 *
 * SPDX-License-Identifier: MIT
 */

static void ft_emit_cpuid_helper_epilogue(uint32_t **out);

/* The bytewise accesses use separate temporaries for limit and base. */
static bool ft_emit_descriptor_addr(uint32_t **out, const FastTemplateFields *fields,
                                    target_ulong pc, int *addr, int *offset)
{
    if (fields->modrm_mod == 3) {
        return false;
    }

    if (!ft_emit_rip_or_mem_addr(out, fields, pc, addr)) {
        return false;
    }
    *offset = ft_mem_access_offset(fields, *addr);
#ifndef QUICKTRANS_LATU
    int disp = *offset;
    if (ft_fits_simm12(disp)) {
        FT_LA_ADDI_D_EMIT(out, la_t4, *addr, disp);
    } else {
        int tmp = ft_scratch_avoid3(*addr, la_t4, -1);
        if (!ft_emit_li32(out, tmp, (uint32_t)disp)) {
            return false;
        }
        FT_LA_ADD_D_EMIT(out, la_t4, *addr, tmp);
    }
    *addr = la_t4;
    *offset = 0;
#endif
    return true;
}

#ifdef QUICKTRANS_LATU
/* Same segment cache and CS mode policy as legacy store_ireg_to_ir1_seg.
 * t2 holds the zero-extended selector; preserve r21 (return target).
 */
static void ft_emit_latu_store_seg(uint32_t **out, int seg)
{
#ifndef QUICKTRANS_LATU_I386
    FastBranchLabel mode64 = { 0 }, mode_done = { 0 };
    FastBranchFixup mode64_fix, mode_done_fix;
#endif
    FastBranchLabel ldt = { 0 }, table_done = { 0 };
    FastBranchFixup ldt_fix, table_done_fix;

    ft_emit_store_env(out, la_t2,
                      offsetof(CPUX86State, segs[0].selector) +
                      seg * sizeof(SegmentCache),
                      FT_LA_OPCODE_ST_W);
#ifndef QUICKTRANS_LATU_I386
    if (seg == R_CS) {
        FT_LA_ORI_EMIT(out, la_t1, la_zero, 0x23);
        ft_emit_branch_placeholder(out, &mode64_fix, FT_BRANCH_BNE,
                                   la_t2, la_t1, &mode64);
        ft_emit_store_env(out, la_zero, offsetof(CPUX86State, sys.codemode),
                          FT_LA_OPCODE_ST_W);
        ft_emit_load_env(out, la_t0, offsetof(CPUX86State, hflags), FT_LA_OPCODE_LD_W);
        ft_emit_li32(out, la_t1, ~HF_CS64_MASK);
        FT_LA_AND_EMIT(out, la_t0, la_t0, la_t1);
        ft_emit_li32(out, la_t1, HF_CS32_MASK);
        FT_LA_OR_EMIT(out, la_t0, la_t0, la_t1);
        ft_emit_branch_placeholder(out, &mode_done_fix, FT_BRANCH_BEQ,
                                   la_zero, la_zero, &mode_done);
        ft_bind_branch_label(&mode64, *out);
        FT_LA_ORI_EMIT(out, la_t1, la_zero, 1);
        ft_emit_store_env(out, la_t1, offsetof(CPUX86State, sys.codemode),
                          FT_LA_OPCODE_ST_W);
        ft_emit_load_env(out, la_t0, offsetof(CPUX86State, hflags), FT_LA_OPCODE_LD_W);
        ft_emit_li32(out, la_t1, HF_CS32_MASK | HF_SS32_MASK | HF_CS64_MASK);
        FT_LA_OR_EMIT(out, la_t0, la_t0, la_t1);
        ft_emit_li32(out, la_t1, ~HF_ADDSEG_MASK);
        FT_LA_AND_EMIT(out, la_t0, la_t0, la_t1);
        ft_bind_branch_label(&mode_done, *out);
        ft_resolve_branch_fixup(&mode64_fix);
        ft_resolve_branch_fixup(&mode_done_fix);
        ft_emit_store_env(out, la_t0, offsetof(CPUX86State, hflags), FT_LA_OPCODE_ST_W);
    }

#endif
    FT_LA_ANDI_EMIT(out, la_t1, la_t2, 4);
    ft_emit_branch_placeholder(out, &ldt_fix, FT_BRANCH_BNE, la_t1, la_zero, &ldt);
    ft_emit_load_env(out, la_t0, offsetof(CPUX86State, gdt.base), FT_LA_LD_TARGET);
    ft_emit_branch_placeholder(out, &table_done_fix, FT_BRANCH_BEQ,
                               la_zero, la_zero, &table_done);
    ft_bind_branch_label(&ldt, *out);
    ft_emit_load_env(out, la_t0, offsetof(CPUX86State, ldt.base), FT_LA_LD_TARGET);
    ft_bind_branch_label(&table_done, *out);
    ft_resolve_branch_fixup(&ldt_fix);
    ft_resolve_branch_fixup(&table_done_fix);
    FT_LA_BSTRPICK_D_EMIT(out, la_t1, la_t2, 15, 3);
    FT_LA_SLLI_D_EMIT(out, la_t1, la_t1, 3);
    FT_LA_ADD_D_EMIT(out, la_t0, la_t0, la_t1);
    FT_LA_LD_D_EMIT(out, la_t0, la_t0, 0);
    FT_LA_BSTRPICK_D_EMIT(out, la_t1, la_t0, 39, 16);
    FT_LA_BSTRPICK_D_EMIT(out, la_t3, la_t0, 63, 56);
    FT_LA_BSTRINS_D_EMIT(out, la_t1, la_t3, 31, 24);
    ft_emit_store_env(out, la_t1,
                      offsetof(CPUX86State, segs[0].base) +
                      seg * sizeof(SegmentCache),
                      FT_LA_ST_TARGET);
    ft_emit_li32(out, la_t1, 0xffffffffu);
    ft_emit_store_env(out, la_t1,
                      offsetof(CPUX86State, segs[0].limit) +
                      seg * sizeof(SegmentCache),
                      FT_LA_OPCODE_ST_W);
    FT_LA_BSTRPICK_D_EMIT(out, la_t1, la_t0, 55, 40);
    FT_LA_ORI_EMIT(out, la_t1, la_t1, 1);
    FT_LA_SLLI_D_EMIT(out, la_t1, la_t1, 8);
    ft_emit_store_env(out, la_t1,
                      offsetof(CPUX86State, segs[0].flags) +
                      seg * sizeof(SegmentCache),
                      FT_LA_OPCODE_ST_W);
}
#endif

static int ft_emit_call_pcmpistri_helper(uint32_t **out,
                                         const FastTemplateFields *fields,
                                         target_ulong pc);
static int ft_emit_call_pcmpistrm_helper(uint32_t **out,
                                         const FastTemplateFields *fields,
                                         target_ulong pc);
static int ft_emit_call_pcmpestri_helper(uint32_t **out,
                                         const FastTemplateFields *fields,
                                         target_ulong pc);
static int ft_emit_call_pcmpestrm_helper(uint32_t **out,
                                         const FastTemplateFields *fields,
                                         target_ulong pc);
static int ft_emit_fxsave_restore_helper(uint32_t **out,
                                         const FastTemplateFields *fields,
                                         target_ulong pc, bool restore);
#if (defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)) || defined(QUICKTRANS_LATU_I386)
#define FT_HAS_XSAVE_HELPER 1
static int ft_emit_xsave_restore_helper(uint32_t **out,
                                        const FastTemplateFields *fields,
                                        target_ulong pc);
#endif
static int ft_emit_fsave_restore_helper(uint32_t **out,
                                        const FastTemplateFields *fields,
                                        target_ulong pc, bool restore);
static int ft_emit_fenv_helper(uint32_t **out,
                               const FastTemplateFields *fields,
                               target_ulong pc, bool restore);
static void ft_emit_default_helper_call_via(uint32_t **out, void *func,
                                            unsigned pointer_args,
                                            int target_reg,
                                            bool static_context);

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
static int ft_io_width_bytes(const FastTemplateFields *fields)
{
    if ((fields->opcode0 & 1) == 0) {
        return 1;
    }
    return fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 2 : 4;
}

static bool ft_io_needs_permission_check(const TranslationBlock *tb)
{
    int cpl = tb->flags & HF_CPL_MASK;
    int iopl = (tb->flags & HF_IOPL_MASK) >> HF_IOPL_SHIFT;

    return (tb->flags & HF_PE_MASK) &&
           (cpl > iopl || (tb->flags & HF_VM_MASK));
}

static void ft_emit_io_port_arg(uint32_t **out,
                                const FastTemplateFields *fields)
{
    if (fields->opcode0 >= 0xe4 && fields->opcode0 <= 0xe7) {
        FT_LA_ORI_EMIT(out, la_a1, la_zero, fields->imm & 0xff);
        return;
    }

    ft_emit_load_env(out, la_a1, lsenv_offset_of_gpr(lsenv, rdx_index),
                     FT_LA_OPCODE_LD_D);
    FT_LA_BSTRPICK_D_EMIT(out, la_a1, la_a1, 15, 0);
}

static void ft_emit_io_can_do(uint32_t **out, TranslationBlock *tb,
                              bool enabled)
{
    int offset;

    if (!(tb->cflags & CF_USE_ICOUNT)) {
        return;
    }
    offset = (int)offsetof(X86CPU, parent_obj.can_do_io) -
             (int)offsetof(X86CPU, env);
    FT_LA_ADDI_D_EMIT(out, la_a3, la_zero, enabled ? 1 : 0);
    ft_emit_store_env(out, la_a3, offset, FT_LA_OPCODE_ST_W);
}

static void ft_emit_io_check(uint32_t **out,
                             const FastTemplateFields *fields,
                             TranslationBlock *tb, int bytes,
                             bool static_context)
{
    if (!ft_io_needs_permission_check(tb)) {
        return;
    }
    ft_emit_io_port_arg(out, fields);
    ft_emit_cpu_env_ptr(out, la_a0);
    FT_LA_ADDI_D_EMIT(out, la_a2, la_zero, bytes);
    ft_emit_default_helper_call(out, (void *)helper_check_io,
                                1u << 0, static_context);
}

static void ft_emit_io_breakpoint(uint32_t **out,
                                  const FastTemplateFields *fields,
                                  TranslationBlock *tb, target_ulong pc,
                                  int bytes, bool static_context)
{
    if (!(tb->flags & HF_IOBPT_MASK)) {
        return;
    }
    ft_emit_io_port_arg(out, fields);
    ft_emit_cpu_env_ptr(out, la_a0);
    FT_LA_ADDI_D_EMIT(out, la_a2, la_zero, bytes);
    ft_emit_li64(out, la_a3, pc + fields->size);
    ft_emit_default_helper_call(out, (void *)helper_bpt_io,
                                1u << 0, static_context);
}

static void *ft_io_in_helper(int bytes)
{
    return bytes == 1 ? (void *)helper_inb :
           bytes == 2 ? (void *)helper_inw : (void *)helper_inl;
}

static void *ft_io_out_helper(int bytes)
{
    return bytes == 1 ? (void *)helper_outb :
           bytes == 2 ? (void *)helper_outw : (void *)helper_outl;
}
#endif

static int ft_emit_helper_indirect_exit(uint32_t **out, TranslationBlock *tb,
                                        uint32_t *code, int target,
                                        bool is_ret)
{
    ft_prepare_ret_indirect_goto(tb, code);
#if defined(QUICKTRANS_LATU) && !defined(QUICKTRANS_LATU_MINIMAL_HOST)
    if (target != la_r21) {
        FT_LA_OR_EMIT(out, la_r21, target, la_zero);
    }
    return (*out - code) + latx_indirect_goto_macro_emit_for_fast(*out);
#elif defined(QUICKTRANS_LATU)
    return 0;
#else
    return (*out - code) +
           ft_emit_lats_indirect_lookup_exit(tb, out, target, la_t1, is_ret);
#endif
}

static void ft_emit_interrupt_helper(uint32_t **out, target_ulong pc,
                                     int intno, int next_eip_addend)
{
#ifdef CONFIG_SOFTMMU
    bool static_context = ft_emit_default_helper_prologue(out, false);
#else
    ft_emit_helper_prologue(out);
#endif
#ifdef QUICKTRANS_LATU_I386
    /* INT exits to the CPU loop, which reloads FCSR on guest re-entry. */
    FT_LA_MOVFCSR2GR_EMIT(out, la_t0, 0);
    ft_emit_store_env(out, la_t0, lsenv_offset_of_fcsr(lsenv),
                      FT_LA_OPCODE_ST_W);
#endif
    ft_emit_li64(out, la_t0, pc);
    ft_emit_store_env(out, la_t0, lsenv_offset_of_eip(lsenv),
                      FT_LA_ST_TARGET);
    ft_emit_cpu_env_ptr(out, la_a0);
    FT_LA_ADDI_D_EMIT(out, la_a1, la_zero, intno);
    FT_LA_ADDI_D_EMIT(out, la_a2, la_zero, next_eip_addend);
#ifdef CONFIG_SOFTMMU
    ft_emit_default_helper_call(out, (void *)helper_raise_interrupt, 1u << 0,
                                static_context);
#else
    ft_emit_host_call(out, (void *)helper_raise_interrupt, 1u << 0);
#endif
    FT_LA_BREAK_EMIT(out, 0);
}

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
static bool ft_lats_cr8_regular_tb(const TranslationBlock *tb)
{
    return tb && !(tb->flags & (HF_CPL_MASK | HF_GUEST_MASK | HF_TF_MASK |
                                HF_INHIBIT_IRQ_MASK)) &&
           !(tb_cflags(tb) & (CF_USE_ICOUNT | CF_SINGLE_STEP)) &&
           (tb_cflags(tb) & CF_COUNT_MASK) != 1;
}

static bool ft_lats_cr8_read_continues(const TranslationBlock *tb,
                                       const FastTemplateFields *fields)
{
    if (fields->opcode1 != 0x20 || !ft_lats_cr8_regular_tb(tb)) {
        return false;
    }
    if (fields->prefix0 == dt_X86_PREFIX_LOCK) {
        CPUX86State *env = lsenv->cpu_state;
        return !ft_modrm_reg_index(fields) &&
               (env->features[FEAT_8000_0001_ECX] & CPUID_EXT3_CR8LEG);
    }
    return ft_modrm_reg_index(fields) == 8;
}

/* Return the branch from the inline path to the common instruction exit.
 * With SVM active the caller keeps the intercept and virtual TPR helpers. */
static uint32_t *ft_emit_lats_cr8(uint32_t **out, int reg, bool write)
{
    const int apic = (int)offsetof(X86CPU, apic_state) - (int)offsetof(X86CPU, env);
    const int requests = (int)offsetof(X86CPU, parent_obj.interrupt_request) -
                         (int)offsetof(X86CPU, env);
    FastBranchLabel helper = { 0 };
    FastBranchFixup no_apic, virtual_tpr, virtual_irq, stale_irq, pending;
    uint32_t *done;

    ft_emit_load_env(out, la_a5, apic, FT_LA_OPCODE_LD_D);
    ft_emit_branch_placeholder(out, &no_apic, FT_BRANCH_BEQ, la_a5, la_zero, &helper);
    ft_emit_load_env(out, la_a5, offsetof(CPUX86State, hflags2), FT_LA_OPCODE_LD_WU);
    FT_LA_ANDI_EMIT(out, la_a5, la_a5, HF2_VINTR_MASK);
    ft_emit_branch_placeholder(out, &virtual_tpr, FT_BRANCH_BNE, la_a5, la_zero, &helper);

    if (write) {
        ft_emit_load_env(out, la_a6, offsetof(CPUX86State, int_ctl), FT_LA_OPCODE_LD_WU);
        FT_LA_ANDI_EMIT(out, la_a5, la_a6, V_IRQ_MASK);
        ft_emit_branch_placeholder(out, &virtual_irq, FT_BRANCH_BNE, la_a5, la_zero, &helper);
        ft_emit_load_env(out, la_a5, requests, FT_LA_OPCODE_LD_WU);
        FT_LA_ANDI_EMIT(out, la_a5, la_a5, CPU_INTERRUPT_VIRQ);
        ft_emit_branch_placeholder(out, &stale_irq, FT_BRANCH_BNE, la_a5, la_zero, &helper);

        FT_LA_SLLI_D_EMIT(out, la_a5, reg, 4);
        ft_emit_store_env(out, la_a5, lsenv_offset_of_tpr(lsenv), FT_LA_OPCODE_ST_B);
        /* Publish the priority before checking for a concurrent IRQ. Let
         * the APIC helper arbitrate any pending vector and request TB exit. */
        FT_LA_DBAR_EMIT(out, 0);
        ft_emit_load_env(out, la_a5, lsenv_offset_of_irrv(lsenv), FT_LA_OPCODE_LD_W);
        ft_emit_branch_placeholder(out, &pending, FT_BRANCH_BGE, la_a5, la_zero, &helper);
        FT_LA_BSTRINS_D_EMIT(out, la_a6, reg, 3, 0);
        ft_emit_store_env(out, la_a6, offsetof(CPUX86State, int_ctl), FT_LA_OPCODE_ST_W);
    } else {
        ft_emit_load_env(out, reg, lsenv_offset_of_tpr(lsenv), FT_LA_OPCODE_LD_BU);
        FT_LA_SRLI_D_EMIT(out, reg, reg, 4);
    }
    done = *out;
    FT_LA_B_EMIT(out, 0);
    ft_bind_branch_label(&helper, *out);
    ft_resolve_branch_fixup(&no_apic);
    ft_resolve_branch_fixup(&virtual_tpr);
    if (write) {
        ft_resolve_branch_fixup(&virtual_irq);
        ft_resolve_branch_fixup(&stale_irq);
        ft_resolve_branch_fixup(&pending);
    }
    return done;
}

static void ft_emit_system_dmw_ptr(uint32_t **out, int reg)
{
    if (hamt_enabled() && hamt_mode_dmw()) {
        FT_LA_LU52I_D_EMIT(out, reg, reg, -0x700);
    }
}

static void ft_emit_system_seg_cache(uint32_t **out, int seg, int selector,
                                     uint32_t flags)
{
    ft_emit_store_env(out, selector,
                      offsetof(CPUX86State, segs[seg].selector),
                      FT_LA_OPCODE_ST_W);
    ft_emit_store_env(out, la_zero,
                      offsetof(CPUX86State, segs[seg].base),
                      FT_LA_ST_TARGET);
    ft_emit_li32(out, la_t2, UINT32_MAX);
    ft_emit_store_env(out, la_t2,
                      offsetof(CPUX86State, segs[seg].limit),
                      FT_LA_OPCODE_ST_W);
    ft_emit_li32(out, la_t2, flags);
    ft_emit_store_env(out, la_t2,
                      offsetof(CPUX86State, segs[seg].flags),
                      FT_LA_OPCODE_ST_W);
}

static bool ft_emit_fast_system_syscall(uint32_t **out, TranslationBlock *tb,
                                        target_ulong pc, int size)
{
    const uint32_t cs_flags = DESC_G_MASK | DESC_P_MASK | DESC_S_MASK |
                              DESC_CS_MASK | DESC_R_MASK | DESC_A_MASK |
                              DESC_L_MASK;
    const uint32_t ss_flags = DESC_G_MASK | DESC_B_MASK | DESC_P_MASK |
                              DESC_S_MASK | DESC_W_MASK | DESC_A_MASK;
    FastBranchLabel helper = { 0 };
    FastBranchLabel lookup = { 0 };
    FastBranchFixup sce_miss;
    FastBranchFixup mode_miss;
    FastBranchFixup tf_miss;
    FastBranchFixup cache_miss;
    FastBranchFixup invalid_miss;
    FastBranchFixup flags_miss;
    FastBranchFixup pc_miss;

    if (!option_opt_syscall || !tb) {
        return false;
    }

    ft_emit_load_env(out, la_t0, lsenv_offset_of_efer(lsenv),
                     FT_LA_OPCODE_LD_D);
    FT_LA_ANDI_EMIT(out, la_t0, la_t0, MSR_EFER_SCE);
    ft_emit_branch_placeholder(out, &sce_miss, FT_BRANCH_BEQ, la_t0,
                               la_zero, &helper);

    ft_emit_load_env(out, la_t0, lsenv_offset_of_hflags(lsenv),
                     FT_LA_OPCODE_LD_WU);
    ft_emit_li32(out, la_t1, HF_LMA_MASK | HF_CS64_MASK);
    FT_LA_AND_EMIT(out, la_t2, la_t0, la_t1);
    ft_emit_branch_placeholder(out, &mode_miss, FT_BRANCH_BNE, la_t2,
                               la_t1, &helper);

    /* A surviving trap flag requires the architectural helper. */
    ft_emit_load_env(out, la_t0, lsenv_offset_of_eflags(lsenv),
                     FT_LA_OPCODE_LD_WU);
    ft_emit_load_env(out, la_t1, lsenv_offset_of_fmask(lsenv),
                     FT_LA_OPCODE_LD_D);
    FT_LA_ANDN_EMIT(out, la_t0, la_t0, la_t1);
    FT_LA_ANDI_EMIT(out, la_t0, la_t0, TF_MASK);
    ft_emit_branch_placeholder(out, &tf_miss, FT_BRANCH_BNE, la_t0,
                               la_zero, &helper);

    ft_emit_li64(out, ft_gpr(rcx_index), pc + size);
    if (!ft_emit_collect_rflags(out)) {
        return false;
    }
    FT_LA_OR_EMIT(out, ft_gpr(r11_index), la_t0, la_zero);

    ft_emit_load_env(out, la_t0, lsenv_offset_of_eflags(lsenv),
                     FT_LA_OPCODE_LD_WU);
    ft_emit_load_env(out, la_t1, lsenv_offset_of_fmask(lsenv),
                     FT_LA_OPCODE_LD_D);
    ft_emit_li32(out, la_t2, RF_MASK);
    FT_LA_OR_EMIT(out, la_t1, la_t1, la_t2);
    FT_LA_ANDN_EMIT(out, la_t0, la_t0, la_t1);
    ft_emit_store_env(out, la_t0, lsenv_offset_of_eflags(lsenv),
                      FT_LA_OPCODE_ST_W);

    FT_LA_ANDI_EMIT(out, la_t1, la_t0,
                    CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C);
    ft_emit_store_env(out, la_t1, lsenv_offset_of_cc_src(lsenv),
                      FT_LA_ST_TARGET);
    ft_emit_li32(out, la_t2, CC_OP_EFLAGS);
    ft_emit_store_env(out, la_t2, lsenv_offset_of_cc_op(lsenv),
                      FT_LA_OPCODE_ST_D);
    FT_LA_X86MTFLAG_EMIT(out, la_t1, 0x3f);
    FT_LA_SRLI_D_EMIT(out, la_t1, la_t0, 10);
    FT_LA_ANDI_EMIT(out, la_t1, la_t1, 1);
    FT_LA_SLLI_D_EMIT(out, la_t1, la_t1, 1);
    FT_LA_ADDI_D_EMIT(out, la_t2, la_zero, 1);
    FT_LA_SUB_D_EMIT(out, la_t1, la_t2, la_t1);
    ft_emit_store_env(out, la_t1, lsenv_offset_of_df(lsenv),
                      FT_LA_OPCODE_ST_W);

    ft_emit_load_env(out, la_t0, lsenv_offset_of_star(lsenv),
                     FT_LA_OPCODE_LD_D);
    FT_LA_SRLI_D_EMIT(out, la_t1, la_t0, 32);
    FT_LA_BSTRPICK_D_EMIT(out, la_t1, la_t1, 15, 0);
    FT_LA_BSTRINS_D_EMIT(out, la_t1, la_zero, 1, 0);
    ft_emit_system_seg_cache(out, R_CS, la_t1, cs_flags);
    FT_LA_ADDI_D_EMIT(out, la_t1, la_t1, 8);
    FT_LA_BSTRINS_D_EMIT(out, la_t1, la_zero, 1, 0);
    ft_emit_system_seg_cache(out, R_SS, la_t1, ss_flags);

    ft_emit_load_env(out, la_t0, lsenv_offset_of_hflags(lsenv),
                     FT_LA_OPCODE_LD_WU);
    ft_emit_li32(out, la_t1,
                 HF_CS32_MASK | HF_SS32_MASK | HF_CS64_MASK);
    FT_LA_OR_EMIT(out, la_t0, la_t0, la_t1);
    ft_emit_li32(out, la_t1,
                 HF_ADDSEG_MASK | HF_CPL_MASK | HF_MPX_EN_MASK);
    FT_LA_ANDN_EMIT(out, la_t0, la_t0, la_t1);
    ft_emit_store_env(out, la_t0, lsenv_offset_of_hflags(lsenv),
                      FT_LA_OPCODE_ST_W);
    ft_emit_load_env(out, la_t0, lsenv_offset_of_hflags2(lsenv),
                     FT_LA_OPCODE_LD_WU);
    ft_emit_li32(out, la_t1, HF2_MPX_PR_MASK);
    FT_LA_ANDN_EMIT(out, la_t0, la_t0, la_t1);
    ft_emit_store_env(out, la_t0, lsenv_offset_of_hflags2(lsenv),
                      FT_LA_OPCODE_ST_W);

#ifdef HAMT_BREAK_CODE_TOPLV0
    if (hamt_enabled() && hamt_enable_plv()) {
        FT_LA_BREAK_EMIT(out, HAMT_BREAK_CODE_TOPLV0);
    }
#endif

    ft_emit_load_env(out, la_t1, lsenv_offset_of_lstar(lsenv),
                     FT_LA_OPCODE_LD_D);
    ft_emit_store_env(out, la_t1, lsenv_offset_of_eip(lsenv),
                      FT_LA_ST_TARGET);

    /* The kernel TB may use f0-f7, so preserve live MMX state first. */
    ft_emit_save_fprs_for_exception(out);

    /* Only mode 2 stores a TranslationBlock with a verifiable identity. */
    if (option_opt_syscall == 2) {
        add_misc_flags(tb, MF_END_SYSCALL);
        ft_emit_load_env(out, la_t0, lsenv_offset_of_syscall_tb(lsenv),
                         FT_LA_OPCODE_LD_D);
        ft_emit_branch_placeholder(out, &cache_miss, FT_BRANCH_BEQ, la_t0,
                                   la_zero, &lookup);
        ft_emit_system_dmw_ptr(out, la_t0);
        ft_emit_load_env(out, la_t1, lsenv_offset_of_eip(lsenv),
                         FT_LA_LD_TARGET);
        FT_LA_LD_D_EMIT(out, la_t2, la_t0, offsetof(TranslationBlock, pc));
        ft_emit_branch_placeholder(out, &pc_miss, FT_BRANCH_BNE, la_t1,
                                   la_t2, &lookup);
        FT_LA_LD_WU_EMIT(out, la_t2, la_t0, offsetof(TranslationBlock, cflags));
        ft_emit_li32(out, la_t3, CF_INVALID);
        FT_LA_AND_EMIT(out, la_t2, la_t2, la_t3);
        ft_emit_branch_placeholder(out, &invalid_miss, FT_BRANCH_BNE, la_t2,
                                   la_zero, &lookup);

        ft_emit_load_env(out, la_t2, lsenv_offset_of_eflags(lsenv),
                         FT_LA_OPCODE_LD_WU);
        ft_emit_li32(out, la_t3,
                     IOPL_MASK | TF_MASK | RF_MASK | VM_MASK | AC_MASK);
        FT_LA_AND_EMIT(out, la_t2, la_t2, la_t3);
        ft_emit_load_env(out, la_t3, lsenv_offset_of_hflags(lsenv),
                         FT_LA_OPCODE_LD_WU);
        FT_LA_OR_EMIT(out, la_t2, la_t2, la_t3);
        FT_LA_LD_WU_EMIT(out, la_t3, la_t0, offsetof(TranslationBlock, flags));
        ft_emit_branch_placeholder(out, &flags_miss, FT_BRANCH_BNE, la_t2,
                                   la_t3, &lookup);

        FT_LA_LD_D_EMIT(out, la_t0, la_t0, offsetof(TranslationBlock, tc.ptr));
        ft_emit_system_dmw_ptr(out, la_t0);
        FT_LA_JIRL_EMIT(out, la_zero, la_t0, 0);
        ft_bind_branch_label(&lookup, *out);
        ft_resolve_branch_fixup(&cache_miss);
        ft_resolve_branch_fixup(&pc_miss);
        ft_resolve_branch_fixup(&invalid_miss);
        ft_resolve_branch_fixup(&flags_miss);
        /* The dispatcher uses the source TB to publish the checked target. */
        ft_emit_lats_tb_addr(out, tb);
        ft_emit_jump_epilogue(out, ft_context_switch_retn_target(0), la_a4);
    } else {
        ft_emit_jump_epilogue(out, ft_context_switch_ret0_target(), la_a4);
    }
    ft_prepare_tu_env_dispatch_exit(tb, 0);

    ft_bind_branch_label(&helper, *out);
    ft_resolve_branch_fixup(&sce_miss);
    ft_resolve_branch_fixup(&mode_miss);
    ft_resolve_branch_fixup(&tf_miss);
    ft_emit_raise_syscall(out, tb, pc, size);
    return true;
}
#endif

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
/* LATS soft-FPU keeps guest masks in hflags. Hardware enables are zero,
 * except V when its masked-invalid recovery option is enabled.
 * Clobbers t0/t2/t3, preserving the environment memory address in t4. */
static void ft_emit_lats_soft_fcsr_from_mxcsr(uint32_t **out, int mxcsr)
{
    FT_LA_BSTRPICK_W_EMIT(out, la_t0, mxcsr, 14, 13);
    FT_LA_ANDI_EMIT(out, la_t2, la_t0, 1);
    FT_LA_SLLI_W_EMIT(out, la_t2, la_t2, 1);
    FT_LA_XOR_EMIT(out, la_t0, la_t0, la_t2);
    FT_LA_SLLI_W_EMIT(out, la_t2, la_t0, FCSR_OFF_RM);
    FT_LA_SLLI_W_EMIT(out, la_t3, mxcsr, 2);
    FT_LA_BITREV_4B_EMIT(out, la_t3, la_t3);
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t3, 27, 24);
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t3, 19, 16);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 0, 0);
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t3, 28, 28);
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t3, 20, 20);
    if (ft_fast_masked_v_enabled()) {
        FT_LA_ORI_EMIT(out, la_t2, la_t2, 1u << FCSR_OFF_EN_V);
    }
    FT_LA_MOVGR2FCSR_EMIT(out, 0, la_t2);
}
#endif

static void ft_emit_fcsr_sticky_from_mxcsr(uint32_t **out, int fcsr, int mxcsr,
                                          bool loading_mxcsr)
{
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    /* In hard-float LATU, FNSTSW consumes the host sticky flags. Preserve
     * pending x87 exceptions and leave SSE status in env->mxcsr. */
    if (loading_mxcsr && !option_soft_fpu) {
        return;
    }
#endif
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    /* Four MXCSR flags are contiguous. Place IE above them in FCSR
     * and keep the hardware mapping independent of MXCSR.DE. */
    FT_LA_BITREV_W_EMIT(out, la_t3, mxcsr);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, la_t3, 29, 26);
    FT_LA_BSTRPICK_W_EMIT(out, la_t4, mxcsr, 0, 0);
    FT_LA_BSTRINS_W_EMIT(out, la_t3, la_t4, 4, 4);
    FT_LA_BSTRINS_W_EMIT(out, fcsr, la_t3, FCSR_OFF_FLAGS_V, FCSR_OFF_FLAGS_I);
#else
    FT_LA_BSTRINS_W_EMIT(out, fcsr, la_zero, FCSR_OFF_FLAGS_V,
                         FCSR_OFF_FLAGS_I);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 0, 0);
    FT_LA_BSTRINS_W_EMIT(out, fcsr, la_t3, FCSR_OFF_FLAGS_V,
                         FCSR_OFF_FLAGS_V);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 2, 2);
    FT_LA_BSTRINS_W_EMIT(out, fcsr, la_t3, FCSR_OFF_FLAGS_Z,
                         FCSR_OFF_FLAGS_Z);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 3, 3);
    FT_LA_BSTRINS_W_EMIT(out, fcsr, la_t3, FCSR_OFF_FLAGS_O,
                         FCSR_OFF_FLAGS_O);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 4, 4);
    FT_LA_BSTRINS_W_EMIT(out, fcsr, la_t3, FCSR_OFF_FLAGS_U,
                         FCSR_OFF_FLAGS_U);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 5, 5);
    FT_LA_BSTRINS_W_EMIT(out, fcsr, la_t3, FCSR_OFF_FLAGS_I,
                         FCSR_OFF_FLAGS_I);
#endif
}

static void ft_emit_fcsr_from_mxcsr(uint32_t **out, int mxcsr,
                                   bool loading_mxcsr)
{
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    if (option_soft_fpu) {
        ft_emit_lats_soft_fcsr_from_mxcsr(out, mxcsr);
        return;
    }
#endif

    FT_LA_MOVFCSR2GR_EMIT(out, la_t2, 0);
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    /* Reverse MXCSR masks 12..9 into bits 0..3 and put mask 7 in
     * bit 4. FCSR uses enables, so invert the five bits together. */
    FT_LA_BITREV_W_EMIT(out, la_t3, mxcsr);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, la_t3, 22, 19);
    FT_LA_BSTRPICK_W_EMIT(out, la_t4, mxcsr, 7, 7);
    FT_LA_BSTRINS_W_EMIT(out, la_t3, la_t4, 4, 4);
    FT_LA_XORI_EMIT(out, la_t3, la_t3, 31);
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t3, FCSR_OFF_EN_V, FCSR_OFF_EN_I);
#else
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_zero, FCSR_OFF_EN_V,
                         FCSR_OFF_EN_I);

    /* MXCSR mask bits are inverted relative to FCSR enable bits. */
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 7, 7);
    FT_LA_XORI_EMIT(out, la_t3, la_t3, 1);
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t3, FCSR_OFF_EN_V,
                         FCSR_OFF_EN_V);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 9, 9);
    FT_LA_XORI_EMIT(out, la_t3, la_t3, 1);
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t3, FCSR_OFF_EN_Z,
                         FCSR_OFF_EN_Z);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 10, 10);
    FT_LA_XORI_EMIT(out, la_t3, la_t3, 1);
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t3, FCSR_OFF_EN_O,
                         FCSR_OFF_EN_O);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 11, 11);
    FT_LA_XORI_EMIT(out, la_t3, la_t3, 1);
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t3, FCSR_OFF_EN_U,
                         FCSR_OFF_EN_U);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 12, 12);
    FT_LA_XORI_EMIT(out, la_t3, la_t3, 1);
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t3, FCSR_OFF_EN_I,
                         FCSR_OFF_EN_I);
#endif

    ft_emit_fcsr_sticky_from_mxcsr(out, la_t2, mxcsr, loading_mxcsr);

    FT_LA_BSTRPICK_W_EMIT(out, la_t3, mxcsr, 14, 13);
    FT_LA_ANDI_EMIT(out, la_t4, la_t3, 1);
    FT_LA_BEQ_EMIT(out, la_t4, la_zero, 2);
    FT_LA_XORI_EMIT(out, la_t3, la_t3, 2);
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t3, FCSR_OFF_RM + 1,
                         FCSR_OFF_RM);
    FT_LA_MOVGR2FCSR_EMIT(out, 0, la_t2);
}

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
/* LATS keeps CPUX86State in s0; short MXCSR field accesses need no copy. */
static void ft_emit_lats_mxcsr_load(uint32_t **out, int dst, int offset)
{
    if (ft_offset_fits_imm12(offset)) {
        FT_LA_LD_WU_EMIT(out, dst, la_s0, offset);
    } else {
        ft_emit_load_env(out, dst, offset, FT_LA_OPCODE_LD_WU);
    }
}

static void ft_emit_lats_mxcsr_store(uint32_t **out, int src, int offset)
{
    if (ft_offset_fits_imm12(offset)) {
        FT_LA_ST_W_EMIT(out, src, la_s0, offset);
    } else {
        ft_emit_store_env(out, src, offset, FT_LA_OPCODE_ST_W);
    }
}

/* Legacy soft-FPU LDMXCSR only maintains the exception-enable summary. */
static void ft_emit_lats_mxcsr_hflags(uint32_t **out, int mxcsr)
{
    FT_LA_BSTRPICK_W_EMIT(out, la_t0, mxcsr, 12, 7);
    FT_LA_XORI_EMIT(out, la_t0, la_t0, 0x3f);
    FT_LA_ANDI_EMIT(out, la_t0, la_t0, 0x3d);
    FT_LA_SLTU_EMIT(out, la_t0, la_zero, la_t0);
    ft_emit_lats_mxcsr_load(out, la_t2, offsetof(CPUX86State, hflags));
    FT_LA_BSTRINS_W_EMIT(out, la_t2, la_t0, HF_SIGFPE_ON, HF_SIGFPE_ON);
    ft_emit_lats_mxcsr_store(out, la_t2, offsetof(CPUX86State, hflags));
}

/* A return cached before the FP mode change can target the old translation. */
static void ft_emit_lats_ras_tp_clear(uint32_t **out)
{
    if (option_rastoptp) {
        FT_LA_ADDI_D_EMIT(out, la_tp, la_zero, 0);
        ft_emit_store_env(out, la_zero, offsetof(CPUX86State, ras_tp.top),
                          FT_LA_OPCODE_ST_W);
        ft_emit_store_env(out, la_zero, offsetof(CPUX86State, ras_tp.reset_pending),
                          FT_LA_OPCODE_ST_W);
    }
}
#endif

#if defined(CONFIG_SOFTMMU) || defined(QUICKTRANS_LATU)
/* Match update_mxcsr_status without a host call. Always rewrite the exception
 * flags: identical MXCSR loads may follow an SSE helper that raised flags. */
static void ft_emit_mxcsr_status(uint32_t **out, int mxcsr)
{
    const int status = offsetof(CPUX86State, sse_status);
    const uint64_t rounding = (uint64_t)float_round_nearest_even |
        ((uint64_t)float_round_down << 8) |
        ((uint64_t)float_round_up << 16) |
        ((uint64_t)float_round_to_zero << 24);

    QEMU_BUILD_BUG_ON(sizeof(((float_status *)0)->float_rounding_mode) != 1);
    QEMU_BUILD_BUG_ON(sizeof(((float_status *)0)->float_exception_flags) != 2);
    QEMU_BUILD_BUG_ON(float_flag_invalid != 1 || float_flag_divbyzero != 2 ||
                      float_flag_overflow != 4 || float_flag_underflow != 8 ||
                      float_flag_inexact != 16);
    FT_LA_BSTRPICK_W_EMIT(out, la_t0, mxcsr, 14, 13);
    FT_LA_SLLI_D_EMIT(out, la_t0, la_t0, 3);
    ft_emit_li64(out, la_t2, rounding);
    FT_LA_SRL_D_EMIT(out, la_t0, la_t2, la_t0);
    ft_emit_store_env(out, la_t0,
                     status + offsetof(float_status, float_rounding_mode),
                     FT_LA_OPCODE_ST_B);

    FT_LA_SRLI_D_EMIT(out, la_t0, mxcsr, 1);
    FT_LA_ANDI_EMIT(out, la_t0, la_t0, 0x1e);
    FT_LA_ANDI_EMIT(out, la_t2, mxcsr, 1);
    FT_LA_OR_EMIT(out, la_t0, la_t0, la_t2);
    ft_emit_store_env(out, la_t0,
                     status + offsetof(float_status, float_exception_flags),
                     FT_LA_OPCODE_ST_H);

    FT_LA_BSTRPICK_W_EMIT(out, la_t0, mxcsr, 6, 6);
    ft_emit_store_env(out, la_t0,
                     status + offsetof(float_status, flush_inputs_to_zero),
                     FT_LA_OPCODE_ST_B);
    FT_LA_BSTRPICK_W_EMIT(out, la_t0, mxcsr, 15, 15);
    ft_emit_store_env(out, la_t0,
                     status + offsetof(float_status, flush_to_zero),
                     FT_LA_OPCODE_ST_B);

}

#endif

static void ft_emit_mxcsr_flags_from_fcsr(uint32_t **out, int mxcsr)
{
#ifdef QUICKTRANS_LATU
    /* Reverse the five contiguous FCSR flags. Split out invalid-operation
     * so MXCSR's denormal-operand flag (bit 1) remains untouched. */
    FT_LA_MOVFCSR2GR_EMIT(out, la_t2, 0);
    FT_LA_BITREV_W_EMIT(out, la_t2, la_t2);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, la_t2,
                          31 - FCSR_OFF_FLAGS_V, 31 - FCSR_OFF_FLAGS_V);
    FT_LA_BSTRPICK_W_EMIT(out, la_t2, la_t2,
                          31 - FCSR_OFF_FLAGS_I, 31 - FCSR_OFF_FLAGS_Z);
    FT_LA_ALSL_W_EMIT(out, la_t3, la_t2, la_t3, 1);
    FT_LA_OR_EMIT(out, mxcsr, mxcsr, la_t3);
#else
    FT_LA_MOVFCSR2GR_EMIT(out, la_t2, 0);
    FT_LA_BSTRPICK_W_EMIT(out, la_t3, la_t2, FCSR_OFF_FLAGS_V,
                          FCSR_OFF_FLAGS_V);
    FT_LA_BSTRPICK_W_EMIT(out, la_t4, la_t2, FCSR_OFF_FLAGS_Z,
                          FCSR_OFF_FLAGS_Z);
    FT_LA_SLLI_D_EMIT(out, la_t4, la_t4, 2);
    FT_LA_OR_EMIT(out, la_t3, la_t3, la_t4);
    FT_LA_BSTRPICK_W_EMIT(out, la_t4, la_t2, FCSR_OFF_FLAGS_O,
                          FCSR_OFF_FLAGS_O);
    FT_LA_SLLI_D_EMIT(out, la_t4, la_t4, 3);
    FT_LA_OR_EMIT(out, la_t3, la_t3, la_t4);
    FT_LA_BSTRPICK_W_EMIT(out, la_t4, la_t2, FCSR_OFF_FLAGS_U,
                          FCSR_OFF_FLAGS_U);
    FT_LA_SLLI_D_EMIT(out, la_t4, la_t4, 4);
    FT_LA_OR_EMIT(out, la_t3, la_t3, la_t4);
    FT_LA_BSTRPICK_W_EMIT(out, la_t4, la_t2, FCSR_OFF_FLAGS_I,
                          FCSR_OFF_FLAGS_I);
    FT_LA_SLLI_D_EMIT(out, la_t4, la_t4, 5);
    FT_LA_OR_EMIT(out, la_t3, la_t3, la_t4);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    if (option_soft_fpu) {
        /* Legacy FXSAVE/STMXCSR replace the hardware-backed flag bits.
         * OR would retain a software IE set by masked-invalid recovery
         * after the handler has cleared the hardware flag. Preserve DE. */
        FT_LA_BSTRINS_W_EMIT(out, mxcsr, la_t3, 0, 0);
        FT_LA_SRLI_W_EMIT(out, la_t3, la_t3, 2);
        FT_LA_BSTRINS_W_EMIT(out, mxcsr, la_t3, 5, 2);
        return;
    }
#endif
    FT_LA_OR_EMIT(out, mxcsr, mxcsr, la_t3);
#endif
}

#ifndef QUICKTRANS_LATU
static bool ft_emit_lats_static_helper_context(uint32_t **out,
                                                bool prologue,
                                                bool nofp)
{
    CPUState *cpu;
    CPUArchState *env;
    int mtcc_id;
    ADDR target;

    if (!scs_enabled()) {
        return false;
    }
    cpu = current_cpu;
    env = cpu ? cpu->env_ptr : NULL;
    mtcc_id = env ? curr_mtcc(env) : 0;
    if (prologue) {
        if (nofp) {
            target = GET_SC_TABLE_OFFSET(
                mtcc_id, scs_prologue_nofp,
                lsenv->tr_data->tcg_region_offset);
        } else {
            target = GET_SC_TABLE_OFFSET(
                mtcc_id, scs_prologue,
                lsenv->tr_data->tcg_region_offset);
        }
    } else {
        if (nofp) {
            target = GET_SC_TABLE_OFFSET(
                mtcc_id, scs_epilogue_nofp,
                lsenv->tr_data->tcg_region_offset);
        } else {
            target = GET_SC_TABLE_OFFSET(
                mtcc_id, scs_epilogue,
                lsenv->tr_data->tcg_region_offset);
        }
    }

    ft_emit_lats_static_call(out, target, la_t0, false);
    return true;
}

static bool ft_emit_lats_nofp_helper(uint32_t **out, void *func)
{
    bool static_context = ft_emit_nofp_helper_prologue(out);

    ft_emit_cpu_env_ptr(out, la_a0);
    ft_emit_default_helper_call(out, func, 1u << 0, static_context);
    ft_emit_nofp_helper_epilogue(out, static_context);
    return true;
}

static bool ft_emit_lats_selector_helper_prologue(
    uint32_t **out, const FastTemplateFields *fields, target_ulong pc,
    bool *static_context)
{
    int src;

    /* Read guest memory before the static prologue leaves the guest ASID. */
    if (!ft_emit_load_rm16(out, fields, pc, &src)) {
        return false;
    }
    FT_LA_BSTRPICK_D_EMIT(out, la_t0, src, 15, 0);
    ft_emit_store_env(out, la_t0, offsetof(CPUX86State, tmparea[0]),
                      FT_LA_OPCODE_ST_D);
    *static_context = ft_emit_nofp_helper_prologue(out);
    ft_emit_load_env(out, la_a1, offsetof(CPUX86State, tmparea[0]),
                     FT_LA_OPCODE_LD_D);
    return true;
}

static bool ft_emit_lats_selector_default_helper_prologue(
    uint32_t **out, const FastTemplateFields *fields, target_ulong pc,
    bool *static_context)
{
    int src;

    /* Read guest memory before the static prologue leaves the guest ASID. */
    if (!ft_emit_load_rm16(out, fields, pc, &src)) {
        return false;
    }
    FT_LA_BSTRPICK_D_EMIT(out, la_t0, src, 15, 0);
    ft_emit_store_env(out, la_t0, offsetof(CPUX86State, tmparea[0]),
                      FT_LA_OPCODE_ST_D);
    *static_context = ft_emit_default_helper_prologue(out, false);
    ft_emit_load_env(out, la_a1, offsetof(CPUX86State, tmparea[0]),
                     FT_LA_OPCODE_LD_D);
    return true;
}
#endif

static int ft_emit_helper_template(const FastTemplateFields *fields, TranslationBlock *tb, target_ulong pc, uint32_t *code)
{
    uint32_t *out = code;

    (void)tb;

    switch (fields->kind) {
    case FT_IO:
    {
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        bool is_in = fields->id == dt_X86_INS_IN;
        bool static_context;
        int bytes;

        if (!tb) {
            return 0;
        }
        bytes = ft_io_width_bytes(fields);
        static_context = ft_emit_nofp_helper_prologue(&out);
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        ft_emit_io_check(&out, fields, tb, bytes, static_context);
        ft_emit_io_can_do(&out, tb, true);

        ft_emit_io_port_arg(&out, fields);
        ft_emit_cpu_env_ptr(&out, la_a0);
        if (!is_in) {
            ft_emit_load_env(&out, la_a2,
                             lsenv_offset_of_gpr(lsenv, rax_index),
                             FT_LA_OPCODE_LD_D);
        }
        ft_emit_default_helper_call(&out,
                                    is_in ? ft_io_in_helper(bytes) :
                                            ft_io_out_helper(bytes),
                                    1u << 0, static_context);
        int result = la_a0;
        if (is_in && (tb->cflags & CF_USE_ICOUNT)) {
            result = la_t1;
            FT_LA_OR_EMIT(&out, result, la_a0, la_zero);
        }
        ft_emit_io_can_do(&out, tb, false);

        if (is_in) {
            if (bytes == 4) {
                FT_LA_BSTRPICK_D_EMIT(&out, la_a1, result, 31, 0);
            } else {
                ft_emit_load_env(&out, la_a1,
                                 lsenv_offset_of_gpr(lsenv, rax_index),
                                 FT_LA_OPCODE_LD_D);
                if (bytes == 1) {
                    FT_LA_BSTRINS_D_EMIT(&out, la_a1, result, 7, 0);
                } else {
                    FT_LA_BSTRINS_D_EMIT(&out, la_a1, result, 15, 0);
                }
            }
            ft_emit_store_env(&out, la_a1,
                              lsenv_offset_of_gpr(lsenv, rax_index),
                              FT_LA_OPCODE_ST_D);
        }
        ft_emit_io_breakpoint(&out, fields, tb, pc, bytes,
                              static_context);
        ft_emit_nofp_helper_epilogue(&out, static_context);
#else
        ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
#endif
        break;
    }
    case FT_LGDT:
    case FT_LIDT:
    {
        int addr;
        int offset;
        bool code64;
        int base_bytes;

        if (!tb) {
            return 0;
        }
        if (tb->flags & HF_CPL_MASK) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
        if (!ft_emit_descriptor_addr(&out, fields, pc, &addr, &offset)) {
            return 0;
        }
        code64 = (tb->flags & HF_CS64_MASK) != 0;
        base_bytes = code64 ? 8 : 4;
        if (!ft_emit_load_addr_bytes(&out, addr, offset, la_t2, 2) ||
            !ft_emit_load_addr_bytes(&out, addr, offset + 2, la_t3,
                                     base_bytes)) {
            return 0;
        }
        if (!code64 && fields->prefix2 == dt_X86_PREFIX_OPSIZE) {
            FT_LA_BSTRPICK_D_EMIT(&out, la_t3, la_t3, 23, 0);
        }
        ft_emit_store_env(&out, la_t3,
                          fields->kind == FT_LGDT ?
                          ft_lsenv_offset_of_gdtr_base(lsenv) :
                          ft_lsenv_offset_of_idtr_base(lsenv),
                          FT_LA_OPCODE_ST_D);
        ft_emit_store_env(&out, la_t2,
                          fields->kind == FT_LGDT ?
                          ft_lsenv_offset_of_gdtr_limit(lsenv) :
                          ft_lsenv_offset_of_idtr_limit(lsenv),
                          FT_LA_OPCODE_ST_W);
        break;
    }
    case FT_SGDT:
    case FT_SIDT:
    {
        int addr;
        int offset;
        int base_bytes;

        if (!tb) {
            return 0;
        }
        base_bytes = (tb->flags & HF_CS64_MASK) ? 8 : 4;
#ifndef QUICKTRANS_LATU
        if (tb && (tb->flags & HF_UMIP_MASK) && (tb->flags & HF_CPL_MASK)) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
#endif

        if (!ft_emit_descriptor_addr(&out, fields, pc, &addr, &offset)) {
            return 0;
        }
        ft_emit_load_env(&out, la_t2,
                         fields->kind == FT_SGDT ?
                         ft_lsenv_offset_of_gdtr_limit(lsenv) :
                         ft_lsenv_offset_of_idtr_limit(lsenv),
                         FT_LA_OPCODE_LD_WU);
        ft_emit_load_env(&out, la_t3,
                         fields->kind == FT_SGDT ?
                         ft_lsenv_offset_of_gdtr_base(lsenv) :
                         ft_lsenv_offset_of_idtr_base(lsenv),
                         base_bytes == 8 ? FT_LA_OPCODE_LD_D : FT_LA_OPCODE_LD_WU);
#if defined(FT_HAS_USER_RIP_LOAD) && defined(HWCAP_LOONGARCH_UAL)
        /* A long-mode descriptor is ten bytes. Keep the byte-wise stores
         * when it can span pages with different access permissions. */
        if ((tb->flags & HF_CS64_MASK) && ft_rip_relative_mem(fields) &&
            ((pc + fields->size + fields->disp) & ~TARGET_PAGE_MASK) <=
                TARGET_PAGE_SIZE - 10 &&
            ft_fits_simm12(offset) && ft_fits_simm12(offset + 2) &&
            (qemu_getauxval(AT_HWCAP) & HWCAP_LOONGARCH_UAL)) {
            FT_LA_ST_H_EMIT(&out, la_t2, addr, offset);
            FT_LA_ST_D_EMIT(&out, la_t3, addr, offset + 2);
            break;
        }
#endif
        if (!ft_emit_store_addr_bytes(&out, pc, addr, offset, la_t2, 2) ||
            !ft_emit_store_addr_bytes(&out, pc, addr, offset + 2, la_t3,
                                      base_bytes)) {
            return 0;
        }
        break;
    }
    case FT_LLDT:
    case FT_LTR:
    {
#ifndef QUICKTRANS_LATU
        bool static_context;
#else
        int src;
#endif

        if (!tb || !(tb->flags & HF_PE_MASK) || (tb->flags & HF_VM_MASK)) {
            ft_emit_raise_illop(&out, pc);
            break;
        }
        if (tb->flags & HF_CPL_MASK) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }

#ifndef QUICKTRANS_LATU
        if (!ft_emit_lats_selector_default_helper_prologue(
                &out, fields, pc, &static_context)) {
            return 0;
        }
#else
        ft_emit_helper_prologue(&out);
        if (!ft_emit_load_rm16(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_BSTRPICK_D_EMIT(&out, la_a1, src, 15, 0);
#endif
        ft_emit_cpu_env_ptr(&out, la_a0);
#ifndef QUICKTRANS_LATU
        ft_emit_default_helper_call(&out,
                                    fields->kind == FT_LLDT ?
                                    (void *)helper_lldt : (void *)helper_ltr,
                                    1u << 0,
                                    static_context);
        ft_emit_default_helper_epilogue(&out, static_context, false);
#else
        ft_emit_host_call(&out,
                          fields->kind == FT_LLDT ?
                          (void *)helper_lldt : (void *)helper_ltr,
                          1u << 0);
        ft_emit_helper_epilogue(&out);
#endif
        break;
    }
    case FT_SLDT:
    case FT_STR:
        if (!tb || !(tb->flags & HF_PE_MASK) || (tb->flags & HF_VM_MASK)) {
            ft_emit_raise_illop(&out, pc);
            break;
        }
#ifndef QUICKTRANS_LATU
        if (tb && (tb->flags & HF_UMIP_MASK) && (tb->flags & HF_CPL_MASK)) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
#endif
        ft_emit_load_env(&out, la_t0,
                         fields->kind == FT_SLDT ?
                         ft_lsenv_offset_of_ldtr_selector(lsenv) :
                         ft_lsenv_offset_of_tr_selector(lsenv),
                         FT_LA_OPCODE_LD_HU);
        if (fields->modrm_mod != 3) {
            if (!ft_emit_store_rm16(&out, fields, pc, la_t0)) {
                return 0;
            }
        } else if (ft_rex_w(fields)) {
            if (!ft_emit_store_rm64(&out, fields, pc, la_t0)) {
                return 0;
            }
        } else if (fields->prefix2 == dt_X86_PREFIX_OPSIZE) {
            if (!ft_emit_store_rm16(&out, fields, pc, la_t0)) {
                return 0;
            }
        } else if (!ft_emit_store_rm32(&out, fields, pc, la_t0, true)) {
            return 0;
        }
        break;
    case FT_SMSW:
#ifndef QUICKTRANS_LATU
        if (tb && (tb->flags & HF_UMIP_MASK) && (tb->flags & HF_CPL_MASK)) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
#endif
        ft_emit_load_env(&out, la_t0, ft_lsenv_offset_of_cr0(lsenv),
                         FT_LA_OPCODE_LD_D);
        if (fields->modrm_mod != 3) {
            if (!ft_emit_store_rm16(&out, fields, pc, la_t0)) {
                return 0;
            }
        } else if (ft_rex_w(fields)) {
            if (!ft_emit_store_rm64(&out, fields, pc, la_t0)) {
                return 0;
            }
        } else if (fields->prefix2 == dt_X86_PREFIX_OPSIZE) {
            if (!ft_emit_store_rm16(&out, fields, pc, la_t0)) {
                return 0;
            }
        } else if (!ft_emit_store_rm32(&out, fields, pc, la_t0, true)) {
            return 0;
        }
        break;
    case FT_CLTS:
        if (!tb) {
            return 0;
        }
        if (tb->flags & HF_CPL_MASK) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
        ft_emit_load_env(&out, la_t0, ft_lsenv_offset_of_cr0(lsenv),
                         FT_LA_OPCODE_LD_WU);
        ft_emit_li32(&out, la_t1, CR0_TS_MASK);
        FT_LA_ANDN_EMIT(&out, la_t0, la_t0, la_t1);
        ft_emit_store_env(&out, la_t0, ft_lsenv_offset_of_cr0(lsenv),
                          FT_LA_OPCODE_ST_W);
        ft_emit_load_env(&out, la_t0, ft_lsenv_offset_of_hflags(lsenv),
                         FT_LA_OPCODE_LD_WU);
        ft_emit_li32(&out, la_t1, HF_TS_MASK);
        FT_LA_ANDN_EMIT(&out, la_t0, la_t0, la_t1);
        ft_emit_store_env(&out, la_t0, ft_lsenv_offset_of_hflags(lsenv),
                          FT_LA_OPCODE_ST_W);
        ft_emit_li64(&out, la_t0, pc + fields->size);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_t0, la_t1);
        return out - code;
    case FT_CLAC:
    case FT_STAC:
        if (!tb) {
            return 0;
        }
        if (!(((CPUX86State *)lsenv->cpu_state)->features[FEAT_7_0_EBX] &
              CPUID_7_0_EBX_SMAP) || (tb->flags & HF_CPL_MASK)) {
            ft_emit_raise_illop(&out, pc);
            break;
        }
        ft_emit_load_env(&out, la_t0, lsenv_offset_of_eflags(lsenv),
                         FT_LA_OPCODE_LD_WU);
        ft_emit_li32(&out, la_t1, AC_MASK);
        if (fields->kind == FT_CLAC) {
            FT_LA_ANDN_EMIT(&out, la_t0, la_t0, la_t1);
        } else {
            FT_LA_OR_EMIT(&out, la_t0, la_t0, la_t1);
        }
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eflags(lsenv),
                          FT_LA_OPCODE_ST_W);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        ft_emit_li64(&out, la_t0, pc + fields->size);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_t0, la_t1);
        return out - code;
#else
        break;
#endif
    case FT_INVD:
    case FT_WBINVD:
        if (!tb) {
            return 0;
        }
        if (tb->flags & HF_CPL_MASK) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
        } else {
            FT_LA_NOP_EMIT(&out);
        }
        break;
    case FT_MOV_CR:
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    {
        bool write = fields->opcode1 == 0x22;
        int cr = ft_modrm_reg_index(fields);
        int reg = ft_modrm_rm_index(fields);
        uint32_t *inline_done = NULL;
        if (!tb) {
            return 0;
        }
        if (fields->prefix0 == dt_X86_PREFIX_LOCK) {
            CPUX86State *env = lsenv->cpu_state;
            if (cr || !(env->features[FEAT_8000_0001_ECX] & CPUID_EXT3_CR8LEG)) {
                ft_emit_raise_illop(&out, pc);
                break;
            }
            cr = 8;
        }
        if (cr != 0 && cr != 2 && cr != 3 && cr != 4 && cr != 8) {
            ft_emit_raise_illop(&out, pc);
            break;
        }
        if (tb->flags & HF_CPL_MASK) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
        if (cr == 8) {
            ft_emit_io_can_do(&out, tb, true);
        }
        if (cr == 8 && !(tb->flags & HF_GUEST_MASK)) {
            inline_done = ft_emit_lats_cr8(&out, ft_gpr(reg), write);
        }
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv), FT_LA_OPCODE_ST_D);
        bool static_context = ft_emit_default_helper_prologue(&out, false);
        if (tb->flags & HF_GUEST_MASK) {
            ft_emit_cpu_env_ptr(&out, la_a0);
            ft_emit_li32(&out, la_a1, (write ? SVM_EXIT_WRITE_CR0 : SVM_EXIT_READ_CR0) + cr);
            ft_emit_default_helper_call(&out, (void *)helper_svm_check_intercept,
                                        1u << 0, static_context);
        }
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_li32(&out, la_a1, cr);
        if (write) {
            ft_emit_load_env(&out, la_a2, lsenv_offset_of_gpr(lsenv, reg),
                             (tb->flags & HF_CS64_MASK) ? FT_LA_OPCODE_LD_D : FT_LA_OPCODE_LD_WU);
            ft_emit_default_helper_call(&out, (void *)helper_write_crN,
                                        1u << 0, static_context);
        } else {
            ft_emit_default_helper_call(&out, (void *)helper_read_crN,
                                        1u << 0, static_context);
        }
        ft_emit_default_helper_epilogue(&out, static_context, false);
        if (!write) {
            if (tb->flags & HF_CS64_MASK) {
                FT_LA_OR_EMIT(&out, ft_gpr(reg), la_a0, la_zero);
            } else {
                FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(reg), la_a0, 31, 0);
            }
        }
        if (inline_done) {
            ft_patch_branch_to(inline_done, FT_BRANCH_B, la_zero, la_zero, out);
        }
        if (cr == 8) {
            ft_emit_io_can_do(&out, tb, false);
            if (!write && ft_lats_cr8_read_continues(tb, fields)) {
                return out - code;
            }
            if (write && ft_lats_cr8_regular_tb(tb) &&
                !(tb_cflags(tb) & CF_NO_GOTO_TB) && lsenv->tr_data->can_link) {
                ft_emit_lats_direct_link_exit(tb, &out, 0, pc + fields->size,
                                              la_a4, true);
                return out - code;
            }
        }
        ft_emit_li64(&out, la_t0, pc + fields->size);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_t0, la_t1);
        return out - code;
    }
#else
        return 0;
#endif
    case FT_INVPCID:
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    {
        FastTemplateFields offset_fields = *fields;
        int addr, offset, base;
        int seg = fields->segment;
        bool static_context;

        if (!tb || fields->modrm_mod == 3) {
            return 0;
        }
        bool addr16 = !(tb->flags & HF_CS64_MASK) && !fields->addr32;
        offset_fields.segment = -1;
        if (addr16) {
            static const int bases[] = { rbx_index, rbx_index, rbp_index,
                rbp_index, rsi_index, rdi_index, rbp_index, rbx_index };
            static const int indices[] = { rsi_index, rdi_index,
                                          rsi_index, rdi_index };
            int rm = fields->modrm_rm;
            base = (rm == 6 && fields->modrm_mod == 0) ? -1 : bases[rm];
            addr = la_t4;
            ft_emit_li32(&out, addr, (uint16_t)fields->disp);
            if (base >= 0) {
                FT_LA_ADD_D_EMIT(&out, addr, addr, ft_gpr(base));
            }
            if (rm < 4) {
                FT_LA_ADD_D_EMIT(&out, addr, addr, ft_gpr(indices[rm]));
            }
            FT_LA_BSTRPICK_D_EMIT(&out, addr, addr, 15, 0);
        } else if ((tb->flags & HF_CS64_MASK) && fields->addr32 &&
            fields->modrm_mod == 0 && fields->modrm_rm == 5) {
            addr = la_t4;
            ft_emit_li64(&out, addr, (uint32_t)(pc + fields->size + fields->disp));
        } else if (!ft_emit_descriptor_addr(&out, &offset_fields, pc,
                                            &addr, &offset)) {
            return 0;
        }
        if (seg < 0) {
            if (!addr16 && !ft_base_from_modrm_sib_with_index(fields, &base)) {
                base = -1;
            }
            seg = base == rsp_index || base == rbp_index ? R_SS : R_DS;
        }
        if (!(tb->flags & HF_CS64_MASK) || seg == R_FS || seg == R_GS) {
            ft_emit_load_env(&out, la_t0, offsetof(CPUX86State, segs[seg].base),
                             FT_LA_OPCODE_LD_D);
            FT_LA_ADD_D_EMIT(&out, addr, addr, la_t0);
        }
        ft_emit_store_env(&out, addr, offsetof(CPUX86State, tmparea[0]),
                          FT_LA_OPCODE_ST_D);
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_OPCODE_ST_D);
        static_context = ft_emit_default_helper_prologue(&out, false);
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_load_env(&out, la_a1, offsetof(CPUX86State, tmparea[0]),
                         FT_LA_OPCODE_LD_D);
        ft_emit_li32(&out, la_a2, ft_modrm_reg_index(fields));
        ft_emit_li32(&out, la_a3, seg);
        ft_emit_default_helper_call(&out, (void *)helper_invpcid,
                                    1u << 0, static_context);
        ft_emit_default_helper_epilogue(&out, static_context, false);
        ft_emit_li64(&out, la_t0, pc + fields->size);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_t0, la_t1);
        return out - code;
    }
#else
        return 0;
#endif
    case FT_INVLPG:
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    {
        bool static_context;
        bool code64;
        int addr;
        int offset;

        if (!tb || fields->modrm_mod == 3) {
            return 0;
        }
        if (tb->flags & HF_CPL_MASK) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
        if (!ft_emit_rip_or_mem_addr(&out, fields, pc, &addr)) {
            return 0;
        }
        offset = ft_mem_access_offset(fields, addr);
        if (offset) {
            if (ft_fits_simm12(offset)) {
                FT_LA_ADDI_D_EMIT(&out, la_t0, addr, offset);
            } else {
                if (!ft_emit_li32(&out, la_t2, (uint32_t)offset)) {
                    return 0;
                }
                FT_LA_ADD_D_EMIT(&out, la_t0, addr, la_t2);
            }
        } else {
            FT_LA_OR_EMIT(&out, la_t0, addr, la_zero);
        }
        code64 = (tb->flags & HF_CS64_MASK) != 0;
        if (!code64) {
            FT_LA_BSTRPICK_D_EMIT(&out, la_t0, la_t0, 31, 0);
        }
        ft_emit_store_env(&out, la_t0, offsetof(CPUX86State, tmparea[0]),
                          FT_LA_OPCODE_ST_D);

        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        static_context = ft_emit_default_helper_prologue(&out, false);
        ft_emit_load_env(&out, la_a1, offsetof(CPUX86State, tmparea[0]),
                         FT_LA_OPCODE_LD_D);
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_default_helper_call(&out, (void *)helper_flush_page,
                                    1u << 0, static_context);
        ft_emit_default_helper_epilogue(&out, static_context, false);

        ft_emit_li64(&out, la_t0, pc + fields->size);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_t0, la_t1);
        return out - code;
    }
#else
        return 0;
#endif
    case FT_RDPMC:
    {
        bool static_context;

        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        static_context = ft_emit_default_helper_prologue(&out, false);
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_default_helper_call(&out, (void *)helper_rdpmc,
                                    1u << 0, static_context);
        ft_emit_default_helper_epilogue(&out, static_context, false);
        break;
    }
    case FT_RDMSR:
    {
#ifndef QUICKTRANS_LATU
        bool static_context;
#endif

        if (!tb) {
            return 0;
        }
        if (tb->flags & HF_CPL_MASK) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
#ifndef QUICKTRANS_LATU
        static_context = ft_emit_nofp_helper_prologue(&out);
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_default_helper_call(&out, (void *)helper_rdmsr,
                                    1u << 0, static_context);
        ft_emit_nofp_helper_epilogue(&out, static_context);
#else
        ft_emit_helper_prologue(&out);
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_host_call(&out, (void *)helper_rdmsr, 1u << 0);
        ft_emit_helper_epilogue(&out);
#endif
        break;
    }
    case FT_WRMSR:
    {
        bool static_context;

        if (!tb) {
            return 0;
        }
        if (tb->flags & HF_CPL_MASK) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        static_context = ft_emit_default_helper_prologue(&out, false);
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_default_helper_call(&out, (void *)helper_wrmsr,
                                    1u << 0, static_context);
        ft_emit_default_helper_epilogue(&out, static_context, false);
        ft_emit_li64(&out, la_t0, pc + fields->size);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_t0, la_t1);
        return out - code;
    }
    case FT_RSM:
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    {
        bool static_context;

        if (!tb) {
            return 0;
        }
        if (!(tb->flags & HF_SMM_MASK)) {
            ft_emit_raise_illop(&out, pc);
            break;
        }

        ft_emit_li64(&out, la_t0, pc + fields->size);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        static_context = ft_emit_nofp_helper_prologue(&out);
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_default_helper_call(&out, (void *)helper_rsm,
                                    1u << 0, static_context);
        ft_emit_nofp_helper_epilogue(&out, static_context);
        ft_emit_load_env(&out, la_a4, lsenv_offset_of_eip(lsenv),
                         FT_LA_LD_TARGET);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_a4, la_a5);
        return out - code;
    }
#else
        return 0;
#endif
    case FT_SWAPGS:
#ifdef QUICKTRANS_LATU_I386
        ft_emit_raise_illop(&out, pc);
#else
        if (!tb || !(tb->flags & HF_CS64_MASK)) {
            ft_emit_raise_illop(&out, pc);
            break;
        }
        if (tb->flags & HF_CPL_MASK) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
        ft_emit_load_env(&out, la_t0,
                         offsetof(CPUX86State, segs[gs_index].base),
                         FT_LA_LD_TARGET);
        ft_emit_load_env(&out, la_t1,
                         offsetof(CPUX86State, kernelgsbase),
                         FT_LA_OPCODE_LD_D);
        ft_emit_store_env(&out, la_t1,
                          offsetof(CPUX86State, segs[gs_index].base),
                          FT_LA_ST_TARGET);
        ft_emit_store_env(&out, la_t0,
                          offsetof(CPUX86State, kernelgsbase),
                          FT_LA_OPCODE_ST_D);
#endif
        break;
    case FT_LFS:
    case FT_LGS:
    case FT_LSS:
    {
        int addr;
        int offset;
        int dst = ft_modrm_reg_index(fields);
        int data_bytes = fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 2 : 4;
#ifndef QUICKTRANS_LATU
        bool static_context;
        const int selector = la_a2;
#endif

        if (!tb || dst < 0 || dst >= GPR_NUM ||
            ft_rex_w(fields) ||
            !ft_emit_descriptor_addr(&out, fields, pc, &addr, &offset)) {
            return 0;
        }
#ifdef QUICKTRANS_LATU
        const int selector = la_t3;
#endif
        if (!ft_emit_load_addr_bytes(&out, addr, offset, la_t2,
                                     data_bytes) ||
            !ft_emit_load_addr_bytes(&out, addr, offset + data_bytes,
                                     selector, 2)) {
            return 0;
        }
#ifndef QUICKTRANS_LATU
        ft_emit_store_env(&out, la_t2,
                          offsetof(CPUX86State, tmparea[0]),
                          FT_LA_OPCODE_ST_D);
        ft_emit_store_env(&out, selector,
                          offsetof(CPUX86State, tmparea[1]),
                          FT_LA_OPCODE_ST_D);
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_OPCODE_ST_D);
        static_context = ft_emit_nofp_helper_prologue(&out);
        ft_emit_cpu_env_ptr(&out, la_a0);
        FT_LA_ADDI_D_EMIT(&out, la_a1, la_zero,
                          fields->kind == FT_LFS ? fs_index :
                          fields->kind == FT_LGS ? gs_index : ss_index);
        ft_emit_load_env(&out, la_a2, offsetof(CPUX86State, tmparea[1]),
                         FT_LA_OPCODE_LD_D);
        ft_emit_default_helper_call(&out, (void *)helper_load_seg,
                                    1u << 0, static_context);
        ft_emit_nofp_helper_epilogue(&out, static_context);
#else
        ft_emit_host_stack_begin(&out);
        FT_LA_ADDI_D_EMIT(&out, la_sp, la_sp, -16);
        FT_LA_ST_D_EMIT(&out, la_t2, la_sp, 0);
        FT_LA_ST_D_EMIT(&out, selector, la_sp, 8);
        ft_emit_host_stack_end(&out);
        ft_emit_helper_prologue(&out);
        ft_emit_cpu_env_ptr(&out, la_a0);
        FT_LA_ADDI_D_EMIT(&out, la_a1, la_zero,
                          fields->kind == FT_LFS ? fs_index :
                          fields->kind == FT_LGS ? gs_index : ss_index);
        /* Saving helper state can use the selector scratch register. */
        ft_emit_host_stack_begin(&out);
        FT_LA_LD_D_EMIT(&out, la_a2, la_sp, 8);
        ft_emit_host_stack_end(&out);
        ft_emit_host_call(&out, (void *)helper_load_seg, 1u << 0);
        ft_emit_helper_epilogue(&out);
#endif
#ifndef QUICKTRANS_LATU
        ft_emit_load_env(&out, la_t0,
                         offsetof(CPUX86State, tmparea[0]),
                         FT_LA_OPCODE_LD_D);
#else
        ft_emit_host_stack_begin(&out);
        FT_LA_LD_D_EMIT(&out, la_t0, la_sp, 0);
        FT_LA_ADDI_D_EMIT(&out, la_sp, la_sp, 16);
        ft_emit_host_stack_end(&out);
#endif
        if (data_bytes == 2) {
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_t0, 15, 0);
        } else {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), la_t0, 31, 0);
        }
        if (fields->kind == FT_LSS) {
            ft_emit_load_env(&out, la_t0, ft_lsenv_offset_of_hflags(lsenv),
                             FT_LA_OPCODE_LD_WU);
            FT_LA_ORI_EMIT(&out, la_t0, la_t0, HF_INHIBIT_IRQ_MASK);
            ft_emit_store_env(&out, la_t0, ft_lsenv_offset_of_hflags(lsenv),
                              FT_LA_OPCODE_ST_W);
#ifdef QUICKTRANS_LATU
            /* The LATU ret0 epilogue stores r21 to the guest PC. */
            ft_emit_li64(&out, la_r21, pc + fields->size);
            ft_prepare_tu_env_dispatch_exit(tb, 0);
            ft_emit_jump_epilogue(&out, ft_context_switch_ret0_target(), la_t1);
#else
            ft_emit_li64(&out, la_t0, pc + fields->size);
            ft_emit_tu_indirect_dispatch_exit(tb, &out, la_t0, la_t1);
#endif
            return out - code;
        }
        break;
    }
    case FT_HELPER_BCD:
    {
        void *func;

        switch (fields->id) {
        case dt_X86_INS_AAA: func = (void *)helper_aaa; break;
        case dt_X86_INS_AAS: func = (void *)helper_aas; break;
        case dt_X86_INS_DAA: func = (void *)helper_daa; break;
        case dt_X86_INS_DAS: func = (void *)helper_das; break;
        case dt_X86_INS_AAM: func = (void *)helper_aam; break;
        case dt_X86_INS_AAD: func = (void *)helper_aad; break;
        default: return 0;
        }
        if (fields->id == dt_X86_INS_AAM && fields->imm == 0) {
            ft_emit_raise_exception(&out, pc, EXCP00_DIVZ);
            break;
        }
#ifdef QUICKTRANS_LATU
        if (fields->id == dt_X86_INS_DAA || fields->id == dt_X86_INS_DAS) {
            const int ax = ft_gpr(rax_index);
            const bool subtract = fields->id == dt_X86_INS_DAS;

            /* Low-digit adjustment is required when AF was set or AL[3:0] > 9. */
            FT_LA_X86MFFLAG_EMIT(&out, la_t0, AF_USEDEF_BIT | CF_USEDEF_BIT);
            FT_LA_ANDI_EMIT(&out, la_t1, ax, 0xf);
            FT_LA_ADDI_W_EMIT(&out, la_t1, la_t1, 6);
            FT_LA_SRLI_W_EMIT(&out, la_t1, la_t1, 4);
            FT_LA_BSTRPICK_D_EMIT(&out, la_t2, la_t0, 4, 4);
            FT_LA_OR_EMIT(&out, la_t1, la_t1, la_t2);

            /* The high-digit adjustment uses the original AL and CF. DAS also
             * retains a borrow from subtracting six when the original AL was < 6. */
            FT_LA_ANDI_EMIT(&out, la_t2, ax, 0xff);
            FT_LA_SLTUI_EMIT(&out, la_t3, la_t2, 0x9a);
            FT_LA_XORI_EMIT(&out, la_t3, la_t3, 1);
            FT_LA_ANDI_EMIT(&out, la_t0, la_t0, 1);
            FT_LA_OR_EMIT(&out, la_t3, la_t3, la_t0);
            FT_LA_SLLI_W_EMIT(&out, la_t0, la_t1, 4);
            FT_LA_OR_EMIT(&out, la_t0, la_t0, la_t3);
            if (subtract) {
                FT_LA_SLTUI_EMIT(&out, la_t4, la_t2, 6);
                FT_LA_AND_EMIT(&out, la_t4, la_t4, la_t1);
                FT_LA_OR_EMIT(&out, la_t0, la_t0, la_t4);
            }
            FT_LA_ADDI_W_EMIT(&out, la_t4, la_zero, subtract ? -6 : 6);
            FT_LA_MASKEQZ_EMIT(&out, la_t4, la_t4, la_t1);
            FT_LA_ADD_W_EMIT(&out, la_t2, la_t2, la_t4);
            FT_LA_ADDI_W_EMIT(&out, la_t4, la_zero, subtract ? -0x60 : 0x60);
            FT_LA_MASKEQZ_EMIT(&out, la_t4, la_t4, la_t3);
            FT_LA_ADD_W_EMIT(&out, la_t2, la_t2, la_t4);
            FT_LA_BSTRINS_D_EMIT(&out, ax, la_t2, 7, 0);
            FT_LA_X86AND_B_EMIT(&out, la_t2, la_t2);
            FT_LA_X86MTFLAG_EMIT(&out, la_t0, AF_USEDEF_BIT | CF_USEDEF_BIT);
            break;
        }
        if (fields->id == dt_X86_INS_AAA || fields->id == dt_X86_INS_AAS) {
            const int ax = ft_gpr(rax_index);
            uint32_t *adjust_af, *adjust_digit, *finish;

            FT_LA_X86MFFLAG_EMIT(&out, la_t0, AF_USEDEF_BIT);
            FT_LA_ANDI_EMIT(&out, la_t0, la_t0, 0x10);
            adjust_af = out;
            FT_LA_BNEZ_EMIT(&out, la_t0, 0);
            FT_LA_ANDI_EMIT(&out, la_t0, ax, 15);
            FT_LA_SLTUI_EMIT(&out, la_t0, la_t0, 10);
            adjust_digit = out;
            FT_LA_BEQZ_EMIT(&out, la_t0, 0);
            FT_LA_X86MTFLAG_EMIT(&out, la_zero, AF_USEDEF_BIT | CF_USEDEF_BIT);
            finish = out;
            FT_LA_B_EMIT(&out, 0);

            ft_patch_branch_to(adjust_af, FT_BRANCH_BNEZ, la_t0, la_zero, out);
            ft_patch_branch_to(adjust_digit, FT_BRANCH_BEQZ, la_t0, la_zero, out);
            FT_LA_ADDI_W_EMIT(&out, la_t0, ax,
                              fields->id == dt_X86_INS_AAA ? 0x106 : -0x106);
            FT_LA_BSTRINS_D_EMIT(&out, ax, la_t0, 15, 0);
            FT_LA_ORI_EMIT(&out, la_t0, la_zero, 0x11);
            FT_LA_X86MTFLAG_EMIT(&out, la_t0, AF_USEDEF_BIT | CF_USEDEF_BIT);

            ft_patch_branch_to(finish, FT_BRANCH_B, la_zero, la_zero, out);
            FT_LA_BSTRINS_D_EMIT(&out, ax, la_zero, 7, 4);
            break;
        }
        if (fields->id == dt_X86_INS_AAD || fields->id == dt_X86_INS_AAM) {
            const int ax = ft_gpr(rax_index);

            FT_LA_ANDI_EMIT(&out, la_t0, ax, 0xff);
            FT_LA_ORI_EMIT(&out, la_t1, la_zero, fields->imm);
            if (fields->id == dt_X86_INS_AAD) {
                FT_LA_BSTRPICK_D_EMIT(&out, la_t2, ax, 15, 8);
                FT_LA_MUL_W_EMIT(&out, la_t2, la_t2, la_t1);
                FT_LA_ADD_W_EMIT(&out, la_t0, la_t0, la_t2);
                FT_LA_ANDI_EMIT(&out, la_t0, la_t0, 0xff);
                FT_LA_BSTRINS_D_EMIT(&out, ax, la_t0, 15, 0);
            } else {
                FT_LA_DIV_WU_EMIT(&out, la_t2, la_t0, la_t1);
                FT_LA_MOD_WU_EMIT(&out, la_t0, la_t0, la_t1);
                FT_LA_BSTRINS_D_EMIT(&out, ax, la_t2, 15, 8);
                FT_LA_BSTRINS_D_EMIT(&out, ax, la_t0, 7, 0);
            }
            FT_LA_X86AND_B_EMIT(&out, la_t0, la_t0);
            break;
        }
#endif
        ft_emit_helper_prologue(&out);
        ft_emit_cpu_env_ptr(&out, la_a0);
        if (fields->id == dt_X86_INS_AAM || fields->id == dt_X86_INS_AAD) {
            FT_LA_ADDI_D_EMIT(&out, la_a1, la_zero, fields->imm);
        }
        ft_emit_host_call(&out, func, 1u << 0);
        ft_emit_helper_epilogue(&out);
        break;
    }
    case FT_HELPER_INTO:
        ft_emit_helper_prologue(&out);
        ft_emit_cpu_env_ptr(&out, la_a0);
        FT_LA_ADDI_D_EMIT(&out, la_a1, la_zero, fields->size);
        ft_emit_host_call(&out, (void *)helper_into, 1u << 0);
        ft_emit_helper_epilogue(&out);
        break;
    case FT_LAR:
    case FT_LSL:
    {
#ifndef QUICKTRANS_LATU
        bool static_context;
#endif
        void *helper = fields->kind == FT_LAR ?
            (void *)ft_helper_lar : (void *)ft_helper_lsl;
        int dst = ft_modrm_reg_index(fields);
#ifdef QUICKTRANS_LATU
        int src;
#endif
        int width = ft_rex_w(fields) ? 64 :
                    fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 16 : 32;

        if (!tb || !(tb->flags & HF_PE_MASK) || (tb->flags & HF_VM_MASK) ||
            dst < 0 || dst >= GPR_NUM) {
            ft_emit_raise_illop(&out, pc);
            break;
        }

#ifndef QUICKTRANS_LATU
        if (!ft_emit_lats_selector_helper_prologue(
                &out, fields, pc, &static_context)) {
            return 0;
        }
#else
        ft_emit_helper_prologue(&out);
        if (!ft_emit_load_rm16(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_BSTRPICK_D_EMIT(&out, la_a1, src, 15, 0);
#endif
        ft_emit_cpu_env_ptr(&out, la_a0);
#ifndef QUICKTRANS_LATU
        ft_emit_default_helper_call(&out, helper, 1u << 0,
                                    static_context);
        ft_emit_nofp_helper_epilogue(&out, static_context);
#else
        ft_emit_host_call(&out, helper, 1u << 0);
        ft_emit_helper_epilogue(&out);
#endif

        FT_LA_X86MFFLAG_EMIT(&out, la_t0, ZF_USEDEF_BIT);
        FT_LA_BEQ_EMIT(&out, la_t0, la_zero, 2);
        if (width == 64) {
            FT_LA_OR_EMIT(&out, ft_gpr(dst), la_a0, la_zero);
        } else if (width == 32) {
            FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(dst), la_a0, 31, 0);
        } else {
            FT_LA_BSTRINS_D_EMIT(&out, ft_gpr(dst), la_a0, 15, 0);
        }
        break;
    }
    case FT_VERR:
    {
#ifndef QUICKTRANS_LATU
        bool static_context;
#endif
#ifdef QUICKTRANS_LATU
        int src;
#endif

        if (!tb || !(tb->flags & HF_PE_MASK) || (tb->flags & HF_VM_MASK)) {
            ft_emit_raise_illop(&out, pc);
            break;
        }

#ifndef QUICKTRANS_LATU
        if (!ft_emit_lats_selector_helper_prologue(
                &out, fields, pc, &static_context)) {
            return 0;
        }
#else
        ft_emit_helper_prologue(&out);
        if (!ft_emit_load_rm16(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_BSTRPICK_D_EMIT(&out, la_a1, src, 15, 0);
#endif
        ft_emit_cpu_env_ptr(&out, la_a0);
#ifndef QUICKTRANS_LATU
        ft_emit_default_helper_call(&out, (void *)ft_helper_verr, 1u << 0,
                                    static_context);
        ft_emit_nofp_helper_epilogue(&out, static_context);
#else
        ft_emit_host_call(&out, (void *)ft_helper_verr, 1u << 0);
        ft_emit_helper_epilogue(&out);
#endif
        break;
    }
    case FT_VERW:
    {
#ifndef QUICKTRANS_LATU
        bool static_context;
#else
        int src;
#endif

        if (!tb || !(tb->flags & HF_PE_MASK) || (tb->flags & HF_VM_MASK)) {
            ft_emit_raise_illop(&out, pc);
            break;
        }

#ifndef QUICKTRANS_LATU
        if (!ft_emit_lats_selector_helper_prologue(
                &out, fields, pc, &static_context)) {
            return 0;
        }
#else
        ft_emit_helper_prologue(&out);
        if (!ft_emit_load_rm16(&out, fields, pc, &src)) {
            return 0;
        }
        FT_LA_BSTRPICK_D_EMIT(&out, la_a1, src, 15, 0);
#endif
        ft_emit_cpu_env_ptr(&out, la_a0);
#ifndef QUICKTRANS_LATU
        ft_emit_default_helper_call(&out, (void *)ft_helper_verw, 1u << 0,
                                    static_context);
        ft_emit_nofp_helper_epilogue(&out, static_context);
#else
        ft_emit_host_call(&out, (void *)ft_helper_verw, 1u << 0);
        ft_emit_helper_epilogue(&out);
#endif
        break;
    }
    case FT_HELPER_CPUID:
#ifndef QUICKTRANS_LATU
        if (ft_emit_lats_nofp_helper(&out, (void *)helper_cpuid)) {
            break;
        }
#endif
        ft_emit_helper_prologue(&out);
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_host_call(&out, (void *)helper_cpuid, 1u << 0);
        ft_emit_cpuid_helper_epilogue(&out);
        break;
    case FT_HELPER_PCMPISTRI:
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
        if (!fields->imm && fields->modrm_mod == 3 &&
            ft_modrm_reg_index(fields) < XMM_NUM &&
            ft_modrm_reg_index(fields) == ft_modrm_rm_index(fields)) {
            /* Equal-any byte comparison against the same implicit string.
             * A nonempty string matches at index zero. Either input ends
             * early exactly when this register contains a zero byte. */
            int src = ft_xmm(ft_modrm_reg_index(fields));

            FT_LA_VPICKVE2GR_BU_EMIT(&out, la_t0, src, 0);
            FT_LA_SLTUI_EMIT(&out, la_t0, la_t0, 1);
            FT_LA_SLLI_D_EMIT(&out, ft_gpr(rcx_index), la_t0, 4);
            FT_LA_ORI_EMIT(&out, la_t2, la_zero, 0x801);
            FT_LA_MASKNEZ_EMIT(&out, la_t2, la_t2, la_t0);
            FT_LA_VSETANYEQZ_B_EMIT(&out, 0, src);
            FT_LA_MOVCF2GR_EMIT(&out, la_t1, 0);
            FT_LA_SLLI_D_EMIT(&out, la_t3, la_t1, 6);
            FT_LA_SLLI_D_EMIT(&out, la_t1, la_t1, 7);
            FT_LA_OR_EMIT(&out, la_t2, la_t2, la_t3);
            FT_LA_OR_EMIT(&out, la_t2, la_t2, la_t1);
            FT_LA_X86MTFLAG_EMIT(&out, la_t2, 0x3f);
            break;
        }
#endif
        if (!ft_emit_call_pcmpistri_helper(&out, fields, pc)) {
            return 0;
        }
        break;
    case FT_HELPER_PCMPISTRM:
        if (!ft_emit_call_pcmpistrm_helper(&out, fields, pc)) {
            return 0;
        }
        break;
    case FT_HELPER_PCMPESTRI:
        if (!ft_emit_call_pcmpestri_helper(&out, fields, pc)) {
            return 0;
        }
        break;
    case FT_HELPER_PCMPESTRM:
        if (!ft_emit_call_pcmpestrm_helper(&out, fields, pc)) {
            return 0;
        }
        break;
    case FT_HELPER_LDMXCSR:
    {
        int addr;
        int mxcsr_offset = lsenv_offset_of_mxcsr(lsenv);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        FastBranchLabel updated = { 0 };
        FastBranchFixup updated_fixup;
        FastBranchLabel update = { 0 };
        FastBranchFixup update_fixup;
#endif

        if (fields->modrm_mod == 3 ||
            fields->modrm_reg != 2) {
            return 0;
        }
        if (!ft_emit_rip_or_mem_addr(&out, fields, pc, &addr)) {
            return 0;
        }
        FT_LA_LD_WU_EMIT(&out, la_t1, addr, ft_mem_access_offset(fields, addr));
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (option_lazy_mxcsr) {
            ft_emit_lats_mxcsr_load(&out, la_t2, mxcsr_offset);
        }
        if (option_lazy_mxcsr) {
            /* Match the host's opt-in lazy policy, including retained flags
             * when an identical load follows a floating-point operation. */
            ft_emit_lats_mxcsr_load(&out, la_t0,
                                   offsetof(CPUX86State, old_mxcsr));
            /* Restore helpers can change MXCSR without updating old_mxcsr. */
            ft_emit_branch_placeholder(&out, &update_fixup, FT_BRANCH_BNE,
                                       la_t2, la_t1, &update);
            ft_emit_branch_placeholder(&out, &updated_fixup, FT_BRANCH_BEQ,
                                       la_t0, la_t1, &updated);
            ft_bind_branch_label(&update, out);
            ft_resolve_branch_fixup(&update_fixup);
            /* Both fields already equal the input on a lazy hit.  Keep
             * the stale-cache guard, but write only on the update path. */
            ft_emit_lats_mxcsr_store(&out, la_t1,
                                    offsetof(CPUX86State, old_mxcsr));
        }
        ft_emit_lats_mxcsr_store(&out, la_t1, mxcsr_offset);
#else
        ft_emit_store_env(&out, la_t1, mxcsr_offset, FT_LA_OPCODE_ST_W);
#endif
        ft_emit_fcsr_from_mxcsr(&out, la_t1, true);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (option_soft_fpu) {
            ft_emit_lats_mxcsr_hflags(&out, la_t1);
        }
        if (option_lazy_mxcsr) {
            ft_bind_branch_label(&updated, out);
            ft_resolve_branch_fixup(&updated_fixup);
        }
#endif

#ifndef QUICKTRANS_LATU
#ifdef CONFIG_SOFTMMU
        /* Match legacy soft-FPU policy: lazy hits skip hflags too, and
         * LDMXCSR does not maintain the software SSE status fields. */
        if (!option_soft_fpu) {
            ft_emit_mxcsr_status(&out, la_t1);
            ft_emit_lats_mxcsr_hflags(&out, la_t1);
        }
#else
        ft_emit_lats_nofp_helper(&out, (void *)update_mxcsr_status);
#endif
#else
        /* The host rounding mode was set alongside MXCSR above. Apply the
         * remaining update_mxcsr_status stores without spilling guest state. */
        if (ft_offset_fits_imm12(offsetof(CPUX86State, sse_status) +
                                  sizeof(float_status) - 1)) {
            ft_emit_mxcsr_status(&out, la_t1);
        } else {
            ft_emit_helper_prologue(&out);
            ft_emit_cpu_env_ptr(&out, la_a0);
            ft_emit_host_call(&out, (void *)update_mxcsr_status, 1u << 0);
            ft_emit_helper_epilogue(&out);
        }
#endif
        break;
    }
    case FT_HELPER_FXSAVE:
    case FT_HELPER_FXRSTOR:
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (tb && (tb->flags & (HF_EM_MASK | HF_TS_MASK))) {
            return 0;
        }
#endif
        if (!ft_emit_fxsave_restore_helper(
                &out, fields, pc, fields->kind == FT_HELPER_FXRSTOR)) {
            return 0;
        }
        break;
    case FT_HELPER_XSAVE:
    case FT_HELPER_XRSTOR:
    case FT_HELPER_XSAVEOPT:
#ifdef FT_HAS_XSAVE_HELPER
        if (!tb) {
            return 0;
        }
        if (!(((CPUX86State *)lsenv->cpu_state)->features[FEAT_1_ECX] &
              CPUID_EXT_XSAVE) ||
            (fields->kind == FT_HELPER_XSAVEOPT &&
             !(((CPUX86State *)lsenv->cpu_state)->features[FEAT_XSAVE] &
               CPUID_XSAVE_XSAVEOPT))) {
            ft_emit_raise_illop(&out, pc);
            break;
        }
        if (!ft_emit_xsave_restore_helper(&out, fields, pc)) {
            return 0;
        }
#ifdef CONFIG_SOFTMMU
        if (fields->kind == FT_HELPER_XRSTOR) {
            /* The helper restored guest r8/r9 in t0/t1 already. */
            ft_emit_lats_ras_tp_clear(&out);
            ft_emit_li64(&out, la_a4, pc + fields->size);
            ft_emit_tu_indirect_dispatch_exit(tb, &out, la_a4, la_a5);
            return out - code;
        }
#endif
        break;
#else
        return 0;
#endif
    case FT_HELPER_FNSAVE:
    case FT_HELPER_FRSTOR:
        if (!ft_emit_fsave_restore_helper(
                &out, fields, pc, fields->kind == FT_HELPER_FRSTOR)) {
            return 0;
        }
        break;
    case FT_HELPER_FLDENV:
    case FT_HELPER_FNSTENV:
        if (!ft_emit_fenv_helper(
                &out, fields, pc, fields->kind == FT_HELPER_FLDENV)) {
            return 0;
        }
        break;
    case FT_HELPER_SYSCALL:
    {
#ifdef QUICKTRANS_LATU_I386
        return 0;
#else
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (ft_emit_fast_system_syscall(&out, tb, pc, fields->size)) {
            break;
        }
#endif
#ifndef CONFIG_SOFTMMU
        /* These reports are flushed by the linux-user exit cleanup path. */
        bool exit_cleanup_requested =
            (ft_startup_flags() & FT_STARTUP_EXIT_CLEANUP) != 0;

        if (!exit_cleanup_requested) {
            /* Guest exit still needs linux-user's per-thread cleanup. */
            FT_LA_ADDI_D_EMIT(&out, la_t0, la_zero, 231);
            FT_LA_BNE_EMIT(&out, ft_gpr(rax_index), la_t0, 5);
            FT_LA_OR_EMIT(&out, la_a0, ft_gpr(rdi_index), la_zero);
            FT_LA_ADDI_D_EMIT(&out, la_a7, la_zero, 94);
            FT_LA_SYSCALL_EMIT(&out, 0);
            FT_LA_BREAK_EMIT(&out, 0);
        }
#endif

        ft_emit_raise_syscall(&out, tb, pc, fields->size);
        break;
#endif
    }
    case FT_HELPER_SYSENTER:
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    {
        bool static_context;

        if (!tb) {
            return 0;
        }
        if (!(tb->flags & HF_PE_MASK)) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        static_context = ft_emit_default_helper_prologue(&out, false);
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_default_helper_call(&out, (void *)helper_sysenter,
                                    1u << 0, static_context);
        ft_emit_default_helper_epilogue(&out, static_context, false);
        ft_emit_load_env(&out, la_a4, lsenv_offset_of_eip(lsenv),
                         FT_LA_LD_TARGET);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_a4, la_a5);
        return out - code;
    }
#else
        return 0;
#endif
    case FT_HELPER_SYSEXIT:
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    {
        bool static_context;

        if (!tb) {
            return 0;
        }
        if (!(tb->flags & HF_PE_MASK)) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        static_context = ft_emit_default_helper_prologue(&out, false);
        ft_emit_cpu_env_ptr(&out, la_a0);
        FT_LA_ADDI_D_EMIT(&out, la_a1, la_zero,
                          fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 0 : 1);
        ft_emit_default_helper_call(&out, (void *)helper_sysexit,
                                    1u << 0, static_context);
        ft_emit_default_helper_epilogue(&out, static_context, false);
        ft_emit_load_env(&out, la_a4, lsenv_offset_of_eip(lsenv),
                         FT_LA_LD_TARGET);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_a4, la_a5);
        return out - code;
    }
#else
        return 0;
#endif
    case FT_HELPER_SYSRET:
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    {
        bool static_context;

        if (tb && !(tb->flags & HF_CPL_MASK) &&
            !getenv("LATX_QUICKTRANS_STRICT")) {
            return 0;
        }
        if (!tb) {
            return 0;
        }
        if (!(tb->flags & HF_PE_MASK)) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        static_context = ft_emit_default_helper_prologue(&out, false);
        ft_emit_cpu_env_ptr(&out, la_a0);
        FT_LA_ADDI_D_EMIT(&out, la_a1, la_zero,
                          (fields->rex_bits & 8) ? 2 :
                          (fields->prefix2 == dt_X86_PREFIX_OPSIZE ? 0 : 1));
        ft_emit_default_helper_call(&out, (void *)helper_sysret,
                                    1u << 0, static_context);
        ft_emit_default_helper_epilogue(&out, static_context, false);
        ft_emit_load_env(&out, la_a4, lsenv_offset_of_eip(lsenv),
                         FT_LA_LD_TARGET);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_a4, la_a5);
        return out - code;
    }
#else
        return 0;
#endif
    case FT_HELPER_GPF:
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (fields->id == dt_X86_INS_HLT && tb &&
            (tb->flags & (HF_CS64_MASK | HF_CPL_MASK)) == HF_CS64_MASK) {
            bool static_context;

            /* helper_hlt advances EIP by the decoded length before sleeping. */
            ft_emit_li64(&out, la_a4, pc);
            ft_emit_store_env(&out, la_a4, lsenv_offset_of_eip(lsenv),
                              FT_LA_ST_TARGET);
            static_context = ft_emit_default_helper_prologue(&out, false);
            ft_emit_cpu_env_ptr(&out, la_a0);
            FT_LA_ADDI_D_EMIT(&out, la_a1, la_zero, fields->size);
            ft_emit_default_helper_call(&out, (void *)helper_hlt,
                                        1u << 0, static_context);
            FT_LA_BREAK_EMIT(&out, 0);
            return out - code;
        }
        if (tb && (tb->flags & (HF_CS64_MASK | HF_CPL_MASK)) == HF_CS64_MASK &&
            (fields->id == dt_X86_INS_CLI || fields->id == dt_X86_INS_STI)) {
            bool enable = fields->id == dt_X86_INS_STI;
            if (enable && !inhibit_irq_hflags()) {
                return 0;
            }
            ft_emit_load_env(&out, la_a4, lsenv_offset_of_eflags(lsenv),
                             FT_LA_OPCODE_LD_WU);
            if (enable) {
                FT_LA_ORI_EMIT(&out, la_a4, la_a4, IF_MASK);
            } else {
                FT_LA_ORI_EMIT(&out, la_a5, la_zero, IF_MASK);
                FT_LA_ANDN_EMIT(&out, la_a4, la_a4, la_a5);
            }
            ft_emit_store_env(&out, la_a4, lsenv_offset_of_eflags(lsenv),
                              FT_LA_OPCODE_ST_W);
            if (enable && !(tb->flags & HF_INHIBIT_IRQ_MASK)) {
                ft_emit_load_env(&out, la_a4, ft_lsenv_offset_of_hflags(lsenv),
                                 FT_LA_OPCODE_LD_WU);
                ft_emit_li64(&out, la_a5, HF_INHIBIT_IRQ_MASK);
                FT_LA_OR_EMIT(&out, la_a4, la_a4, la_a5);
                ft_emit_store_env(&out, la_a4, ft_lsenv_offset_of_hflags(lsenv),
                                  FT_LA_OPCODE_ST_W);
            }
            ft_emit_li64(&out, la_a4, pc + fields->size);
            ft_emit_tu_indirect_dispatch_exit(tb, &out, la_a4, la_a5);
            return out - code;
        }
#endif
        ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
        break;
    case FT_HELPER_INT:
        ft_emit_interrupt_helper(&out, pc, fields->imm, fields->size);
        break;
    case FT_HELPER_INT3:
        ft_emit_interrupt_helper(&out, pc, EXCP03_INT3, fields->size);
        break;
    case FT_HELPER_IRET:
    case FT_HELPER_IRETD:
#ifdef CONFIG_SOFTMMU
    case FT_HELPER_IRETQ:
    {
        int shift = fields->kind == FT_HELPER_IRETQ ? 2 :
                    fields->kind == FT_HELPER_IRETD ? 1 : 0;
        bool static_context;

        /* Keep the native kernel return sequence in normal LATS mode. */
        if (fields->kind == FT_HELPER_IRETQ && tb &&
            !(tb->flags & HF_CPL_MASK) && !getenv("LATX_QUICKTRANS_STRICT")) {
            return 0;
        }
        if (!tb) {
            return 0;
        }
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        static_context = ft_emit_default_helper_prologue(&out, false);
        ft_emit_cpu_env_ptr(&out, la_a0);
        FT_LA_ADDI_D_EMIT(&out, la_a1, la_zero, shift);
        ft_emit_li64(&out, la_a2, pc + fields->size);
        ft_emit_default_helper_call(&out, (void *)helper_iret_protected,
                                    1u << 0, static_context);
        ft_emit_default_helper_epilogue(&out, static_context, false);
        ft_emit_load_env(&out, la_a4, lsenv_offset_of_eip(lsenv),
                         FT_LA_LD_TARGET);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_a4, la_a5);
        return out - code;
    }
#else
    {
        int shift = fields->kind == FT_HELPER_IRET ? 0 : 1;

        ft_emit_helper_prologue(&out);
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        ft_emit_cpu_env_ptr(&out, la_a0);
        FT_LA_ADDI_D_EMIT(&out, la_a1, la_zero, shift);
        ft_emit_li64(&out, la_a2, pc + fields->size);
        ft_emit_host_call(&out, (void *)helper_iret_protected, 1u << 0);
        ft_emit_helper_epilogue(&out);
        ft_emit_load_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                         FT_LA_LD_TARGET);
        return ft_emit_helper_indirect_exit(&out, tb, code, la_t0, false);
    }
    case FT_HELPER_IRETQ:
        FT_LA_LD_D_EMIT(&out, la_t4, ft_gpr(rsp_index), 0);
        FT_LA_OR_EMIT(&out, la_r21, la_t4, la_zero);
        FT_LA_LD_HU_EMIT(&out, la_t2, ft_gpr(rsp_index), 8);
#ifdef QUICKTRANS_LATU
        ft_emit_latu_store_seg(&out, R_CS);
#else
        ft_emit_store_env(&out, la_t2,
                          offsetof(CPUX86State, segs[cs_index].selector),
                          FT_LA_OPCODE_ST_W);
#endif
        FT_LA_LD_D_EMIT(&out, la_t0, ft_gpr(rsp_index), 16);
        if (!ft_emit_apply_popfq(&out, tb, 64)) {
            return 0;
        }
        FT_LA_LD_HU_EMIT(&out, la_t2, ft_gpr(rsp_index), 32);
#ifdef QUICKTRANS_LATU
        ft_emit_latu_store_seg(&out, R_SS);
#else
        ft_emit_store_env(&out, la_t2,
                          offsetof(CPUX86State, segs[ss_index].selector),
                          FT_LA_OPCODE_ST_W);
#endif
        FT_LA_LD_D_EMIT(&out, la_t3, ft_gpr(rsp_index), 24);
        FT_LA_OR_EMIT(&out, ft_gpr(rsp_index), la_t3, la_zero);
        return ft_emit_helper_indirect_exit(&out, tb, code, la_r21, false);
#endif
    case FT_HELPER_LCALL:
    case FT_HELPER_LJMP:
    {
#ifdef CONFIG_SOFTMMU
        bool call = fields->kind == FT_HELPER_LCALL;
        bool memory = fields->modrm >= 0;
        int width = fields->alu_width;
        bool static_context;

        if (!tb || !(tb->flags & HF_PE_MASK) || (tb->flags & HF_VM_MASK) ||
            (width != 16 && width != 32 && width != 64) ||
            (call && memory)) {
            return 0;
        }
        if (memory) {
            int addr;

            if (!ft_emit_rip_or_mem_addr(&out, fields, pc, &addr)) {
                return 0;
            }
            int offset = ft_mem_access_offset(fields, addr);
            if (ft_fits_simm12(offset)) {
                FT_LA_ADDI_D_EMIT(&out, la_t4, addr, offset);
            } else {
                int disp = ft_scratch_avoid3(addr, la_t4, -1);
                if (!ft_emit_li32(&out, disp, (uint32_t)offset)) {
                    return 0;
                }
                FT_LA_ADD_D_EMIT(&out, la_t4, addr, disp);
            }
            /* Both guest reads must finish before entering the host context. */
            if (width == 64) {
                FT_LA_LD_D_EMIT(&out, la_a2, la_t4, 0);
            } else if (width == 32) {
                FT_LA_LD_WU_EMIT(&out, la_a2, la_t4, 0);
            } else {
                FT_LA_LD_HU_EMIT(&out, la_a2, la_t4, 0);
            }
            FT_LA_LD_HU_EMIT(&out, la_a1, la_t4, width / 8);
            ft_emit_store_env(&out, la_a2, offsetof(CPUX86State, tmparea[0]),
                              FT_LA_OPCODE_ST_D);
            ft_emit_store_env(&out, la_a1, offsetof(CPUX86State, tmparea[1]),
                              FT_LA_OPCODE_ST_D);
        }

        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        static_context = ft_emit_default_helper_prologue(&out, false);
        ft_emit_cpu_env_ptr(&out, la_a0);
        if (memory) {
            ft_emit_load_env(&out, la_a2, offsetof(CPUX86State, tmparea[0]),
                             FT_LA_OPCODE_LD_D);
            ft_emit_load_env(&out, la_a1, offsetof(CPUX86State, tmparea[1]),
                             FT_LA_OPCODE_LD_D);
        } else {
            ft_emit_li32(&out, la_a1, fields->imm & 0xffff);
            ft_emit_li64(&out, la_a2, fields->imm64);
        }
        if (call) {
            FT_LA_ADDI_D_EMIT(&out, la_a3, la_zero, width == 32);
            ft_emit_li64(&out, la_a4, pc + fields->size);
            /* Keep the fifth argument (a4) live across helper address setup. */
            ft_emit_default_helper_call_via(&out, (void *)helper_lcall_protected,
                                            1u << 0, la_t4, static_context);
        } else {
            ft_emit_li64(&out, la_a3, pc + fields->size);
            ft_emit_default_helper_call(&out, (void *)helper_ljmp_protected,
                                        1u << 0, static_context);
        }
        ft_emit_default_helper_epilogue(&out, static_context, false);
        ft_emit_load_env(&out, la_a4, lsenv_offset_of_eip(lsenv),
                         FT_LA_LD_TARGET);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_a4, la_a5);
        return out - code;
#else
        int addr;
        int offset;

        if (fields->kind == FT_HELPER_LCALL || fields->modrm < 0) {
            return 0;
        }
#ifndef QUICKTRANS_LATU
        if (fields->alu_width != 64) {
            return 0;
        }
#endif
        if (!ft_emit_rip_or_mem_addr(&out, fields, pc, &addr)) {
            return 0;
        }
        offset = ft_mem_access_offset(fields, addr);
#ifdef QUICKTRANS_LATU
        int bytes = fields->alu_width / 8;
        /* Keep the address out of selector/scratch registers and make the
         * complete far pointer fit the byte-load immediate range. */
        if (!ft_fits_simm12(offset)) {
            return 0;
        }
        FT_LA_ADDI_D_EMIT(&out, la_t4, addr, offset);
        addr = la_t4;
        offset = 0;
#if defined(FT_HAS_USER_RIP_LOAD) && defined(HWCAP_LOONGARCH_UAL) && !defined(QUICKTRANS_LATU_I386)
        if (bytes == 4 && tb && (tb->flags & HF_CS64_MASK) &&
            TARGET_PAGE_BITS == 12 && (qemu_getauxval(AT_HWCAP) & HWCAP_LOONGARCH_UAL)) {
            /* The far-pointer address is in t4. If its six bytes cross a guest
             * page, preserve the order of all six architectural byte loads. */
            const uint32_t byte_loads[] = {
                FT_LA_LD_BU(la_r21, la_t4, 0),
                FT_LA_LD_BU(la_t0, la_t4, 1),
                FT_LA_SLLI_D(la_t0, la_t0, 8),
                FT_LA_OR(la_r21, la_r21, la_t0),
                FT_LA_LD_BU(la_t0, la_t4, 2),
                FT_LA_SLLI_D(la_t0, la_t0, 16),
                FT_LA_OR(la_r21, la_r21, la_t0),
                FT_LA_LD_BU(la_t0, la_t4, 3),
                FT_LA_SLLI_D(la_t0, la_t0, 24),
                FT_LA_OR(la_r21, la_r21, la_t0),
                FT_LA_LD_BU(la_t2, la_t4, 4),
                FT_LA_LD_BU(la_t0, la_t4, 5),
                FT_LA_SLLI_D(la_t0, la_t0, 8),
                FT_LA_OR(la_t2, la_t2, la_t0),
            };
            const uint32_t same_page[] = {
                FT_LA_ANDI(la_t0, la_t4, TARGET_PAGE_SIZE - 1),
                FT_LA_ORI(la_t1, la_zero, TARGET_PAGE_SIZE - 6),
                FT_LA_BLTU(la_t1, la_t0, 4),
                FT_LA_LD_WU(la_r21, la_t4, 0),
                FT_LA_LD_HU(la_t2, la_t4, 4),
                FT_LA_B(1 + ARRAY_SIZE(byte_loads)),
            };
            memcpy(out, same_page, sizeof(same_page));
            out += ARRAY_SIZE(same_page);
            memcpy(out, byte_loads, sizeof(byte_loads));
            out += ARRAY_SIZE(byte_loads);
        } else
#endif
        if ((bytes != 2 && bytes != 4 && bytes != 8) ||
            !ft_emit_load_addr_bytes(&out, addr, offset, la_r21, bytes) ||
            !ft_emit_load_addr_bytes(&out, addr, offset + bytes, la_t2, 2)) {
            return 0;
        }
        ft_emit_latu_store_seg(&out, R_CS);
#else
        FT_LA_LD_D_EMIT(&out, la_t4, addr, offset);
        FT_LA_OR_EMIT(&out, la_r21, la_t4, la_zero);
        FT_LA_LD_HU_EMIT(&out, la_t2, addr, offset + 8);
        ft_emit_store_env(&out, la_t2,
                          offsetof(CPUX86State, segs[cs_index].selector),
                          FT_LA_OPCODE_ST_W);
#endif
        return ft_emit_helper_indirect_exit(&out, tb, code, la_r21, false);
#endif
    }
    case FT_HELPER_RETFQ:
#ifdef CONFIG_SOFTMMU
    {
        bool static_context;

        if (!tb) {
            return 0;
        }
        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        static_context = ft_emit_default_helper_prologue(&out, false);
        ft_emit_cpu_env_ptr(&out, la_a0);
        FT_LA_ADDI_D_EMIT(&out, la_a1, la_zero,
                          fields->alu_width == 16 ? 0 :
                          fields->alu_width == 32 ? 1 : 2);
        ft_emit_li32(&out, la_a2, fields->imm & 0xffff);
        ft_emit_default_helper_call(&out, (void *)helper_lret_protected,
                                    1u << 0, static_context);
        ft_emit_default_helper_epilogue(&out, static_context, false);
        ft_emit_load_env(&out, la_a4, lsenv_offset_of_eip(lsenv),
                         FT_LA_LD_TARGET);
        /* The helper may change CS, privilege and operand size. */
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_a4, la_a5);
        return out - code;
    }
#else
        {
#ifdef QUICKTRANS_LATU
        int slot = fields->alu_width / 8;
        if (slot != 2 && slot != 4 && slot != 8) {
            return 0;
        }
        if (slot == 2) {
            FT_LA_LD_HU_EMIT(&out, la_t4, ft_gpr(rsp_index), 0);
        } else if (slot == 4) {
            FT_LA_LD_WU_EMIT(&out, la_t4, ft_gpr(rsp_index), 0);
        } else {
            FT_LA_LD_D_EMIT(&out, la_t4, ft_gpr(rsp_index), 0);
        }
#else
        int slot = 8;
        FT_LA_LD_D_EMIT(&out, la_t4, ft_gpr(rsp_index), 0);
#endif
        FT_LA_OR_EMIT(&out, la_r21, la_t4, la_zero);
        FT_LA_LD_HU_EMIT(&out, la_t2, ft_gpr(rsp_index), slot);
#ifdef QUICKTRANS_LATU
        ft_emit_latu_store_seg(&out, R_CS);
#else
        ft_emit_store_env(&out, la_t2,
                          offsetof(CPUX86State, segs[cs_index].selector),
                          FT_LA_OPCODE_ST_W);
#endif
#ifdef QUICKTRANS_LATU
        if (!ft_fits_simm12(2 * slot + fields->imm)) {
            if (!ft_emit_li32(&out, la_t2, 2 * slot + fields->imm)) {
                return 0;
            }
            FT_LA_ADD_D_EMIT(&out, ft_gpr(rsp_index),
                            ft_gpr(rsp_index), la_t2);
        } else
#endif
        {
            FT_LA_ADDI_D_EMIT(&out, ft_gpr(rsp_index), ft_gpr(rsp_index),
                              2 * slot + fields->imm);
        }
        return ft_emit_helper_indirect_exit(&out, tb, code, la_r21, false);
        }
#endif
    case FT_HELPER_UD0:
    case FT_HELPER_UD1:
    case FT_HELPER_UD2:
        ft_emit_raise_illop(&out, pc);
        break;
    case FT_XGETBV:
    {
        bool static_context = ft_emit_default_helper_prologue(&out, false);

        ft_emit_cpu_env_ptr(&out, la_a0);
        FT_LA_BSTRPICK_D_EMIT(&out, la_a1, ft_gpr(rcx_index), 31, 0);
        ft_emit_default_helper_call(&out, (void *)helper_xgetbv, 1u << 0,
                                    static_context);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (!static_context) {
            ft_emit_store_env(&out, la_a0,
                              offsetof(CPUX86State, tmparea[0]),
                              FT_LA_OPCODE_ST_D);
        }
#endif
        ft_emit_default_helper_epilogue(&out, static_context, false);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
        if (!static_context) {
            ft_emit_load_env(&out, la_a0,
                             offsetof(CPUX86State, tmparea[0]),
                             FT_LA_OPCODE_LD_D);
        }
#endif
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(rax_index), la_a0, 31, 0);
        FT_LA_BSTRPICK_D_EMIT(&out, ft_gpr(rdx_index), la_a0, 63, 32);
        break;
    }
    case FT_XSETBV:
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    {
        bool static_context;

        if (!tb) {
            return 0;
        }
        if (!(((CPUX86State *)lsenv->cpu_state)->features[FEAT_1_ECX] &
              CPUID_EXT_XSAVE)) {
            ft_emit_raise_illop(&out, pc);
            break;
        }
        if (tb->flags & HF_CPL_MASK) {
            ft_emit_raise_exception(&out, pc, EXCP0D_GPF);
            break;
        }

        ft_emit_li64(&out, la_t0, pc);
        ft_emit_store_env(&out, la_t0, lsenv_offset_of_eip(lsenv),
                          FT_LA_ST_TARGET);
        static_context = ft_emit_default_helper_prologue(&out, false);
        FT_LA_BSTRPICK_D_EMIT(&out, la_a1, ft_gpr(rcx_index), 31, 0);
        FT_LA_BSTRPICK_D_EMIT(&out, la_a2, ft_gpr(rdx_index), 31, 0);
        FT_LA_SLLI_D_EMIT(&out, la_a2, la_a2, 32);
        FT_LA_BSTRPICK_D_EMIT(&out, la_t0, ft_gpr(rax_index), 31, 0);
        FT_LA_OR_EMIT(&out, la_a2, la_a2, la_t0);
        ft_emit_cpu_env_ptr(&out, la_a0);
        ft_emit_default_helper_call(&out, (void *)helper_xsetbv,
                                    1u << 0, static_context);
        ft_emit_default_helper_epilogue(&out, static_context, false);
        ft_emit_li64(&out, la_t0, pc + fields->size);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_t0, la_t1);
        return out - code;
    }
#else
        return 0;
#endif
    default:
        return 0;
    }

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    if (fields->kind == FT_HELPER_LDMXCSR ||
        fields->kind == FT_HELPER_FXRSTOR ||
        fields->kind == FT_HELPER_FNSAVE) {
        if (!tb) {
            return 0;
        }
        if (fields->kind != FT_HELPER_FNSAVE) {
            ft_emit_lats_ras_tp_clear(&out);
        }
        ft_emit_li64(&out, la_a4, pc + fields->size);
        ft_emit_tu_indirect_dispatch_exit(tb, &out, la_a4, la_a5);
    }
#endif
    return (out - code);
}

static void ft_emit_save_fprs_to_env(uint32_t **out)
{
#ifdef QUICKTRANS_LATU
    /* Mode 1 still has host MMX aliases: legacy TB exits save them to env. */
    if (option_soft_fpu == 2) {
#else
    if (option_soft_fpu) {
#endif
        return;
    }

    if (!option_soft_fpu) {
        FT_LA_X86MFTOP_EMIT(out, la_t0);
        ft_emit_store_env(out, la_t0, lsenv_offset_of_top(lsenv),
                          FT_LA_OPCODE_ST_W);
        FT_LA_X86CLRTM_EMIT(out);
    }
    for (int i = 0; i < 8; i++) {
        ft_emit_store_env(out, ft_mmx(i), lsenv_offset_of_mmx(lsenv, i),
                          FT_LA_OPCODE_FST_D);
    }
#if defined(QUICKTRANS_LATU) && defined(LATX_QUICKTRANS_X87_SIGNAL_ABI)
    if (!option_soft_fpu) {
        FT_LA_ORI_EMIT(out, la_t0, la_zero, 1);
        ft_emit_store_env(out, la_t0,
                          offsetof(CPUX86State, qt_hard_signal_protocol_enabled),
                          FT_LA_OPCODE_ST_B);
        ft_emit_load_env(out, la_t0, offsetof(CPUX86State, mode_fpu),
                         FT_LA_OPCODE_LD_BU);
        FT_LA_XORI_EMIT(out, la_t0, la_t0, 1);
        FT_LA_SLLI_D_EMIT(out, la_t0, la_t0, 1);
        ft_emit_store_env(out, la_t0,
                          offsetof(CPUX86State, qt_x87_env_format),
                          FT_LA_OPCODE_ST_B);
    }
#endif
}

static void ft_emit_load_fprs_from_env(uint32_t **out)
{
#ifdef QUICKTRANS_LATU
    if (option_soft_fpu != 2) {
#else
    if (!option_soft_fpu) {
#endif
        for (int i = 0; i < 8; i++) {
            ft_emit_load_env(out, ft_mmx(i), lsenv_offset_of_mmx(lsenv, i),
                             FT_LA_OPCODE_FLD_D);
        }
        if (!option_soft_fpu) {
            ft_emit_x87_top_load(out);
        }
    }
}

static void ft_emit_enter_mmx(uint32_t **out)
{
#if defined(CONFIG_LATX_OPT_NOFP) && !defined(QUICKTRANS_LATU)
    FastBranchLabel ready = { 0 };
    FastBranchFixup ready_fixup;
    int nofp;

    if (!option_soft_fpu) {
        return;
    }

    ft_emit_store_env(out, la_zero, lsenv_offset_of_top(lsenv),
                      FT_LA_OPCODE_ST_W);
    ft_emit_store_env(out, la_zero, lsenv_offset_of_tag_word(lsenv),
                      FT_LA_OPCODE_ST_D);

    nofp = ft_scratch_avoid3(-1, -1, -1);
    ft_emit_load_env(out, nofp, lsenv_offset_of_nofp(lsenv),
                     FT_LA_OPCODE_LD_W);
    ft_emit_branch_placeholder(out, &ready_fixup, FT_BRANCH_BNE, nofp,
                               la_zero, &ready);

    ft_emit_cpu_env_ptr(out, nofp);
    ft_emit_store_env(out, nofp, lsenv_offset_of_nofp(lsenv),
                      FT_LA_OPCODE_ST_W);
    for (int i = 0; i < 8; i++) {
        ft_emit_load_env(out, ft_mmx(i), lsenv_offset_of_mmx(lsenv, i),
                         FT_LA_OPCODE_FLD_D);
    }

    ft_bind_branch_label(&ready, *out);
    ft_resolve_branch_fixup(&ready_fixup);
#else
    ft_emit_store_env(out, la_zero, ft_lsenv_offset_of_mode_fpu(lsenv),
                      FT_LA_OPCODE_ST_D);
#endif
}

static void ft_emit_leave_mmx(uint32_t **out)
{
#if defined(CONFIG_LATX_OPT_NOFP) && !defined(QUICKTRANS_LATU)
    FastBranchLabel ready = { 0 };
    FastBranchFixup ready_fixup;
    int nofp = ft_scratch_avoid3(-1, -1, -1);

    ft_emit_load_env(out, nofp, lsenv_offset_of_nofp(lsenv),
                     FT_LA_OPCODE_LD_W);
    ft_emit_branch_placeholder(out, &ready_fixup, FT_BRANCH_BEQ, nofp,
                               la_zero, &ready);
    for (int i = 0; i < 8; i++) {
        ft_emit_store_env(out, ft_mmx(i), lsenv_offset_of_mmx(lsenv, i),
                          FT_LA_OPCODE_FST_D);
    }
    ft_emit_store_env(out, la_zero, lsenv_offset_of_nofp(lsenv),
                      FT_LA_OPCODE_ST_W);

    ft_bind_branch_label(&ready, *out);
    ft_resolve_branch_fixup(&ready_fixup);
#else
    int mode = ft_scratch_avoid3(-1, -1, -1);

    FT_LA_ORI_EMIT(out, mode, la_zero, 1);
    ft_emit_store_env(out, mode, ft_lsenv_offset_of_mode_fpu(lsenv),
                      FT_LA_OPCODE_ST_D);
#endif
}

static void ft_emit_store_xmm_env(uint32_t **out, int xmm)
{
    int offset = lsenv_offset_of_xmm(lsenv, xmm);
    int env_reg = ft_scratch_avoid3(-1, -1, -1);
    int offset_reg = ft_scratch_avoid3(env_reg, -1, -1);

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    env_reg = la_s8;
#else
    ft_emit_cpu_env_ptr(out, env_reg);
#endif
    if (ft_offset_fits_imm12(offset)) {
        FT_LA_VST_EMIT(out, ft_xmm(xmm), env_reg, offset);
        return;
    }
    ft_emit_li64(out, offset_reg, (uint64_t)(int64_t)offset);
    FT_LA_ADD_D_EMIT(out, offset_reg, env_reg, offset_reg);
    FT_LA_VST_EMIT(out, ft_xmm(xmm), offset_reg, 0);
}

static void ft_emit_load_xmm_env(uint32_t **out, int xmm)
{
    int offset = lsenv_offset_of_xmm(lsenv, xmm);
    int env_reg = ft_scratch_avoid3(-1, -1, -1);
    int offset_reg = ft_scratch_avoid3(env_reg, -1, -1);

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    env_reg = la_s8;
#else
    ft_emit_cpu_env_ptr(out, env_reg);
#endif
    if (ft_offset_fits_imm12(offset)) {
        FT_LA_VLD_EMIT(out, ft_xmm(xmm), env_reg, offset);
        return;
    }
    ft_emit_li64(out, offset_reg, (uint64_t)(int64_t)offset);
    FT_LA_ADD_D_EMIT(out, offset_reg, env_reg, offset_reg);
    FT_LA_VLD_EMIT(out, ft_xmm(xmm), offset_reg, 0);
}

/* Consecutive env slots share one address when their offsets exceed imm12.
 * Keep every vector access and its order; only address construction is shared.
 * Use the same scratch as the single-slot fallback, preserving helper results.
 */
static void ft_emit_xmms_env(uint32_t **out, bool restore)
{
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    int base_offset = 0;
    int base_reg = la_s8;
    int scratch = ft_scratch_avoid3(ft_scratch_avoid3(-1, -1, -1), -1, -1);

    for (int i = 0; i < XMM_NUM; i++) {
        int offset = lsenv_offset_of_xmm(lsenv, i);
        if (!ft_offset_fits_imm12(offset - base_offset)) {
            ft_emit_li64(out, scratch, (uint64_t)(int64_t)offset);
            FT_LA_ADD_D_EMIT(out, scratch, la_s8, scratch);
            base_reg = scratch;
            base_offset = offset;
        }
#if defined(QUICKTRANS_LATU_I386) && defined(CONFIG_LATX_AVX_OPT)
        /* Helper calls must keep the upper YMM lanes live across i386 TBs. */
        if (option_enable_lasx) {
            if (restore) {
                FT_LA_XVLD_EMIT(out, ft_xmm(i), base_reg, offset - base_offset);
            } else {
                FT_LA_XVST_EMIT(out, ft_xmm(i), base_reg, offset - base_offset);
            }
            continue;
        }
#endif
        if (restore) {
            FT_LA_VLD_EMIT(out, ft_xmm(i), base_reg, offset - base_offset);
        } else {
            FT_LA_VST_EMIT(out, ft_xmm(i), base_reg, offset - base_offset);
        }
    }
#else
    for (int i = 0; i < XMM_NUM; i++) {
        if (restore) {
            ft_emit_load_xmm_env(out, i);
        } else {
            ft_emit_store_xmm_env(out, i);
        }
    }
#endif
}

static void ft_emit_save_xmms_to_env(uint32_t **out)
{
    ft_emit_xmms_env(out, false);
}

static void ft_emit_load_xmms_from_env(uint32_t **out)
{
    ft_emit_xmms_env(out, true);
}

static void ft_emit_helper_prologue(uint32_t **out)
{
    ft_emit_save_gprs_to_env(out);
    ft_emit_save_fprs_to_env(out);
    ft_emit_save_xmms_to_env(out);
    ft_emit_save_condition_flags(out);
#if defined(QUICKTRANS_LATU) && defined(LATX_QUICKTRANS_X87_SIGNAL_ABI)
    if (!option_soft_fpu) {
        /* Save FCSR after physical-slot save has cleared TOP mode. */
        FT_LA_MOVFCSR2GR_EMIT(out, la_t0, 0);
        ft_emit_store_env(out, la_t0, lsenv_offset_of_fcsr(lsenv),
                          FT_LA_OPCODE_ST_W);
        FT_LA_ORI_EMIT(out, la_t0, la_zero, 1);
        ft_emit_store_env(out, la_t0, offsetof(CPUX86State, qt_helper_env_saved),
                          FT_LA_OPCODE_ST_B);
    }
#endif
}

static void ft_emit_helper_epilogue_gprs(uint32_t **out, int first_gpr)
{
#if defined(QUICKTRANS_LATU) && defined(LATX_QUICKTRANS_X87_SIGNAL_ABI)
    if (!option_soft_fpu) {
        ft_emit_store_env(out, la_zero,
                          offsetof(CPUX86State, qt_helper_env_saved),
                          FT_LA_OPCODE_ST_B);
    }
#endif
    ft_emit_restore_condition_flags(out);
    ft_emit_load_xmms_from_env(out);
    ft_emit_load_fprs_from_env(out);
    for (int i = first_gpr; i < GPR_NUM; i++) {
        ft_emit_load_env(out, ft_gpr(i), lsenv_offset_of_gpr(lsenv, i),
                         FT_LA_OPCODE_LD_D);
    }
}

static void ft_emit_helper_epilogue(uint32_t **out)
{
    ft_emit_helper_epilogue_gprs(out, 0);
}

/* CPUID changes only its four architectural result registers. Keep every
 * pre-call env snapshot, and retain the other ABI-preserved GPR mappings. */
static void ft_emit_cpuid_helper_epilogue(uint32_t **out)
{
    int first_gpr = 0;
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    while (first_gpr < 8 && ft_gpr(first_gpr) == la_s0 + first_gpr) {
        ++first_gpr;
    }
#endif
    ft_emit_helper_epilogue_gprs(out, first_gpr);
    for (int i = 0; i < first_gpr; ++i) {
        if (i == rax_index || i == rbx_index ||
            i == rcx_index || i == rdx_index) {
            ft_emit_load_env(out, ft_gpr(i), lsenv_offset_of_gpr(lsenv, i),
                             FT_LA_OPCODE_LD_D);
        }
    }
}

/* x87 helpers do not change guest GPRs. Keep the pre-call fault snapshot,
 * but retain ABI-preserved mappings on a normal mode-2 LATU return. */
static void ft_emit_x87_helper_epilogue(uint32_t **out)
{
    int first_gpr = 0;
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    if (option_soft_fpu == 2) {
        while (first_gpr < 8 && ft_gpr(first_gpr) == la_s0 + first_gpr) {
            ++first_gpr;
        }
    }
#endif
    ft_emit_helper_epilogue_gprs(out, first_gpr);
}

#ifndef QUICKTRANS_LATU
static bool ft_emit_nofp_helper_prologue(uint32_t **out)
{
    if (ft_emit_lats_static_helper_context(out, true, true)) {
        return true;
    }

    ft_emit_save_gprs_to_env(out);
    ft_emit_save_xmms_to_env(out);
    ft_emit_save_condition_flags(out);
    return false;
}

static void ft_emit_nofp_helper_epilogue(uint32_t **out,
                                         bool static_context)
{
    if (static_context) {
        ft_emit_lats_static_helper_context(out, false, true);
        return;
    }

    ft_emit_restore_condition_flags(out);
    ft_emit_load_xmms_from_env(out);
    for (int i = 0; i < GPR_NUM; i++) {
        ft_emit_load_env(out, ft_gpr(i), lsenv_offset_of_gpr(lsenv, i),
                         FT_LA_OPCODE_LD_D);
    }
}
#endif

static void ft_emit_lats_helper_mmx_save(uint32_t **out,
                                          bool static_context)
{
#if defined(CONFIG_LATX_OPT_NOFP) && !defined(QUICKTRANS_LATU)
    FastBranchLabel done = { 0 };
    FastBranchFixup done_fixup;
    int mmx_active = ft_gpr(rax_index);

    ft_emit_load_env(out, mmx_active, lsenv_offset_of_nofp(lsenv),
                     FT_LA_OPCODE_LD_W);
    ft_emit_branch_placeholder(out, &done_fixup, FT_BRANCH_BEQ,
                               mmx_active, la_zero, &done);
    if (!static_context) {
        ft_emit_host_stack_begin(out);
    }
    FT_LA_ADDI_D_EMIT(out, la_sp, la_sp, -64);
    for (int i = 0; i < 8; i++) {
        FT_LA_FST_D_EMIT(out, ft_mmx(i), la_sp, i * 8);
    }
    if (!static_context) {
        ft_emit_host_stack_end(out);
    }
    ft_bind_branch_label(&done, *out);
    ft_resolve_branch_fixup(&done_fixup);
#else
    (void)out;
    (void)static_context;
#endif
}

static void ft_emit_lats_helper_mmx_restore(uint32_t **out,
                                             bool static_context)
{
#if defined(CONFIG_LATX_OPT_NOFP) && !defined(QUICKTRANS_LATU)
    FastBranchLabel done = { 0 };
    FastBranchFixup done_fixup;
    int mmx_active = ft_gpr(rax_index);

    ft_emit_branch_placeholder(out, &done_fixup, FT_BRANCH_BEQ,
                               mmx_active, la_zero, &done);
    if (!static_context) {
        ft_emit_host_stack_begin(out);
    }
    for (int i = 0; i < 8; i++) {
        FT_LA_FLD_D_EMIT(out, ft_mmx(i), la_sp, i * 8);
    }
    FT_LA_ADDI_D_EMIT(out, la_sp, la_sp, 64);
    if (!static_context) {
        ft_emit_host_stack_end(out);
    }
    ft_bind_branch_label(&done, *out);
    ft_resolve_branch_fixup(&done_fixup);
#else
    (void)out;
    (void)static_context;
#endif
}

static bool ft_emit_default_helper_prologue(uint32_t **out,
                                            bool helper_uses_fprs)
{
#ifndef QUICKTRANS_LATU
    if (ft_emit_lats_static_helper_context(out, true, false)) {
        if (helper_uses_fprs) {
            ft_emit_lats_helper_mmx_save(out, true);
        }
        return true;
    }
#else
    (void)helper_uses_fprs;
#endif
    ft_emit_helper_prologue(out);
#if defined(CONFIG_LATX_OPT_NOFP) && !defined(QUICKTRANS_LATU)
    if (helper_uses_fprs && option_soft_fpu == 2) {
        ft_emit_lats_helper_mmx_save(out, false);
    }
#endif
    return false;
}

static void ft_emit_default_helper_call_via(uint32_t **out, void *func,
                                            unsigned pointer_args,
                                            int target_reg,
                                            bool static_context)
{
#ifndef QUICKTRANS_LATU
    if (static_context) {
        ft_emit_host_call_in_host_as_via(out, func, pointer_args, target_reg);
        return;
    }
#else
    (void)static_context;
#endif
    ft_emit_host_call_via(out, func, pointer_args, target_reg);
}

static void ft_emit_default_helper_call(uint32_t **out, void *func,
                                       unsigned pointer_args,
                                       bool static_context)
{
    ft_emit_default_helper_call_via(out, func, pointer_args, la_t0,
                                    static_context);
}

static void ft_emit_default_helper_epilogue(uint32_t **out,
                                            bool static_context,
                                            bool helper_uses_fprs)
{
#ifndef QUICKTRANS_LATU
    if (static_context) {
        if (helper_uses_fprs) {
            ft_emit_lats_helper_mmx_restore(out, true);
        }
        ft_emit_lats_static_helper_context(out, false, false);
        return;
    }
#else
    (void)static_context;
    (void)helper_uses_fprs;
#endif
#if defined(CONFIG_LATX_OPT_NOFP) && !defined(QUICKTRANS_LATU)
    if (helper_uses_fprs && option_soft_fpu == 2) {
        ft_emit_lats_helper_mmx_restore(out, false);
    }
#endif
    ft_emit_helper_epilogue(out);
}

/* AES/SHA helpers only update the destination vector.  Guest GPRs in
 * ABI-preserved host registers need no normal-return reload.  Keep the
 * complete pre-call snapshot for faults and all vector/FPR/flags handling. */
static void ft_emit_crypto_helper_epilogue(uint32_t **out, bool static_context)
{
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    int first_gpr = 0;

    (void)static_context;
    while (first_gpr < 8 && ft_gpr(first_gpr) == la_s0 + first_gpr) {
        ++first_gpr;
    }
    ft_emit_helper_epilogue_gprs(out, first_gpr);
#else
    ft_emit_default_helper_epilogue(out, static_context, true);
#endif
}

static void ft_emit_xmm_env_addr(uint32_t **out, int dst, int xmm)
{
    int offset = lsenv_offset_of_xmm(lsenv, xmm);
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    if (ft_offset_fits_imm12(offset)) {
        FT_LA_ADDI_D_EMIT(out, dst, la_s8, offset);
    } else {
        ft_emit_li64(out, dst, (uint64_t)(int64_t)offset);
        FT_LA_ADD_D_EMIT(out, dst, la_s8, dst);
    }
#else
#ifdef CONFIG_SOFTMMU
    /*
     * System-mode helper arguments occupy a0-a4.  Keep their already-built
     * addresses intact while preparing the remaining arguments.
     */
    int env_reg = la_a5;
#else
    int env_reg = ft_scratch_avoid3(dst, -1, -1);
#endif

    ft_emit_cpu_env_ptr(out, env_reg);
    ft_emit_li64(out, dst, (uint64_t)(int64_t)offset);
    FT_LA_ADD_D_EMIT(out, dst, env_reg, dst);
#endif
}

static int ft_emit_call_xmm_helper3(uint32_t **out, void *func,
                                    int dst_xmm, int src1_xmm, int src2_xmm)
{
    uint32_t *start = *out;
    bool static_context = ft_emit_default_helper_prologue(out, true);

    ft_emit_cpu_env_ptr(out, la_a0);
    ft_emit_xmm_env_addr(out, la_a1, dst_xmm);
    ft_emit_xmm_env_addr(out, la_a2, src1_xmm);
    ft_emit_xmm_env_addr(out, la_a3, src2_xmm);
    ft_emit_default_helper_call(out, func, 0xf, static_context);
    ft_emit_crypto_helper_epilogue(out, static_context);
    return *out - start;
}

static int ft_emit_call_sha_reg_helper(uint32_t **out, void *func,
                                       int dst_xmm, int src_xmm,
                                       bool sha256rnds2)
{
    uint32_t *start = *out;
    unsigned pointer_args;
    bool static_context = ft_emit_default_helper_prologue(out, true);

    pointer_args = ft_emit_host_sha_reg_args(out, dst_xmm, src_xmm,
                                             sha256rnds2);
    ft_emit_default_helper_call_via(out, func, pointer_args,
                                    sha256rnds2 ? la_t4 : la_t0,
                                    static_context);
    ft_emit_crypto_helper_epilogue(out, static_context);
    return *out - start;
}

static int ft_emit_call_xmm_helper_imm(uint32_t **out, void *func,
                                       int dst_xmm, int src_xmm, int imm)
{
    uint32_t *start = *out;
    bool static_context = ft_emit_default_helper_prologue(out, true);

    ft_emit_cpu_env_ptr(out, la_a0);
    ft_emit_xmm_env_addr(out, la_a1, dst_xmm);
    ft_emit_xmm_env_addr(out, la_a2, src_xmm);
    ft_emit_li64(out, la_a3, (uint64_t)(uint32_t)imm);
    ft_emit_default_helper_call(out, func, 0x7, static_context);
    ft_emit_crypto_helper_epilogue(out, static_context);
    return *out - start;
}

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
#if defined(TARGET_X86_64) && !defined(QUICKTRANS_LATU_I386)
/* For a positive equal-any comparison, an implicit string ends at its
 * first zero element. Compare each valid left element against all right
 * lanes, then discard lanes at and past the first right terminator. */
static int ft_emit_latu_pcmpistr_any(uint32_t **out,
                                     const FastTemplateFields *fields,
                                     target_ulong pc, bool index_result)
{
    uint32_t *start = *out, *cursor = start, *loop, *empty;
    bool words = fields->imm & 1;
    int left = ft_xmm(ft_modrm_reg_index(fields));
    int right = ft_vscratch + 2;
    int equal = ft_vscratch, hits = ft_vscratch + 1;

    if (fields->modrm_mod == 3) {
        right = ft_xmm(ft_modrm_rm_index(fields));
    } else {
        int addr;
        uint32_t *address_end = start;
        if (!ft_emit_rip_or_mem_addr(&address_end, fields, pc, &addr)) {
            *out = address_end;
            return 0;
        }
        cursor = address_end;
        FT_LA_VLD_EMIT(&cursor, right, addr, ft_mem_access_offset(fields, addr));
    }
    if (words) {
        FT_LA_VSEQI_H_EMIT(&cursor, equal, left, 0);
        FT_LA_VMSKLTZ_H_EMIT(&cursor, equal, equal);
        FT_LA_VSEQI_H_EMIT(&cursor, hits, right, 0);
        FT_LA_VMSKLTZ_H_EMIT(&cursor, hits, hits);
    } else {
        FT_LA_VSEQI_B_EMIT(&cursor, equal, left, 0);
        FT_LA_VMSKLTZ_B_EMIT(&cursor, equal, equal);
        FT_LA_VSEQI_B_EMIT(&cursor, hits, right, 0);
        FT_LA_VMSKLTZ_B_EMIT(&cursor, hits, hits);
    }
    FT_LA_VPICKVE2GR_WU_EMIT(&cursor, la_t0, equal, 0);
    FT_LA_VPICKVE2GR_WU_EMIT(&cursor, la_t1, hits, 0);
    FT_LA_SLTU_EMIT(&cursor, la_t2, la_zero, la_t0);
    FT_LA_SLTU_EMIT(&cursor, la_t3, la_zero, la_t1);
    FT_LA_SLLI_D_EMIT(&cursor, la_t2, la_t2, 7);
    FT_LA_SLLI_D_EMIT(&cursor, la_t3, la_t3, 6);
    FT_LA_OR_EMIT(&cursor, la_t2, la_t2, la_t3);
    FT_LA_ADDI_D_EMIT(&cursor, la_t3, la_t1, -1);
    FT_LA_ANDN_EMIT(&cursor, la_t3, la_t3, la_t1);

    if (words) {
        FT_LA_ORI_EMIT(&cursor, la_t4, la_zero, 0x100);
    } else {
        FT_LA_LU12I_W_EMIT(&cursor, la_t4, 16);
    }
    FT_LA_OR_EMIT(&cursor, la_t0, la_t0, la_t4);
    FT_LA_CTZ_W_EMIT(&cursor, la_t0, la_t0);
    FT_LA_VXOR_V_EMIT(&cursor, hits, hits, hits);
    empty = cursor;
    FT_LA_BEQZ_EMIT(&cursor, la_t0, 0);
    loop = cursor;
    FT_LA_ADDI_D_EMIT(&cursor, la_t0, la_t0, -1);
    if (words) {
        FT_LA_VREPLVE_H_EMIT(&cursor, equal, left, la_t0);
        FT_LA_VSEQ_H_EMIT(&cursor, equal, equal, right);
    } else {
        FT_LA_VREPLVE_B_EMIT(&cursor, equal, left, la_t0);
        FT_LA_VSEQ_B_EMIT(&cursor, equal, equal, right);
    }
    FT_LA_VOR_V_EMIT(&cursor, hits, hits, equal);
    FT_LA_BNEZ_EMIT(&cursor, la_t0, loop - cursor);
    *empty = FT_LA_BEQZ(la_t0, cursor - empty);

    if (words) {
        FT_LA_VMSKLTZ_H_EMIT(&cursor, hits, hits);
    } else {
        FT_LA_VMSKLTZ_B_EMIT(&cursor, hits, hits);
    }
    FT_LA_VPICKVE2GR_WU_EMIT(&cursor, la_t0, hits, 0);
    FT_LA_AND_EMIT(&cursor, la_t0, la_t0, la_t3);
    FT_LA_SLTU_EMIT(&cursor, la_t1, la_zero, la_t0);
    FT_LA_OR_EMIT(&cursor, la_t2, la_t2, la_t1);
    FT_LA_ANDI_EMIT(&cursor, la_t1, la_t0, 1);
    FT_LA_SLLI_D_EMIT(&cursor, la_t1, la_t1, 11);
    FT_LA_OR_EMIT(&cursor, la_t2, la_t2, la_t1);
    FT_LA_X86MTFLAG_EMIT(&cursor, la_t2, 0x3f);
    if (index_result) {
        FT_LA_OR_EMIT(&cursor, la_t0, la_t0, la_t4);
        FT_LA_CTZ_W_EMIT(&cursor, ft_gpr(rcx_index), la_t0);
    } else {
        FT_LA_VXOR_V_EMIT(&cursor, ft_xmm(0), ft_xmm(0), ft_xmm(0));
        FT_LA_VINSGR2VR_W_EMIT(&cursor, ft_xmm(0), la_t0, 0);
    }
    *out = cursor;
    return cursor - start;
}
#endif

#if defined(TARGET_X86_64) && !defined(QUICKTRANS_LATU_I386)
/* Equal-any with explicit signed 32-bit element counts. Each valid element of
 * the left operand is tested against the right-hand lanes at once. */
static int ft_emit_latu_pcmpestr_equal_any(uint32_t **out,
                                           const FastTemplateFields *fields,
                                           target_ulong pc, bool index_result)
{
    uint32_t *start = *out, *cursor = start, *skip_empty, *loop;
    bool words = fields->imm & 1;
    bool self_mask = option_soft_fpu && !words && !index_result && fields->modrm_mod == 3 &&
                     ft_modrm_reg_index(fields) == ft_modrm_rm_index(fields);
    uint32_t *whole_left, *right_prefix;
    int lanes = words ? 8 : 16;
    int left = ft_xmm(ft_modrm_reg_index(fields));
    int right = ft_vscratch + 2;
    int equal = ft_vscratch, any = ft_vscratch + 1;

    if (fields->modrm_mod == 3) {
        right = ft_xmm(ft_modrm_rm_index(fields));
    } else {
        int addr;
        uint32_t *address_end = start;
        if (!ft_emit_rip_or_mem_addr(&address_end, fields, pc, &addr)) {
            *out = address_end;
            return 0;
        }
        cursor = address_end;
        /* The full guest memory operand is read even at zero length. */
        FT_LA_VLD_EMIT(&cursor, right, addr, ft_mem_access_offset(fields, addr));
    }

    FT_LA_SRAI_W_EMIT(&cursor, la_t4, ft_gpr(rax_index), 31);
    FT_LA_XOR_EMIT(&cursor, la_t0, ft_gpr(rax_index), la_t4);
    FT_LA_SUB_W_EMIT(&cursor, la_t0, la_t0, la_t4);
    FT_LA_SRAI_W_EMIT(&cursor, la_t4, ft_gpr(rdx_index), 31);
    FT_LA_XOR_EMIT(&cursor, la_t1, ft_gpr(rdx_index), la_t4);
    FT_LA_SUB_W_EMIT(&cursor, la_t1, la_t1, la_t4);

    FT_LA_SLTUI_EMIT(&cursor, la_t2, la_t0, lanes);
    FT_LA_ORI_EMIT(&cursor, la_t3, la_zero, lanes);
    FT_LA_MASKEQZ_EMIT(&cursor, la_t0, la_t0, la_t2);
    FT_LA_MASKNEZ_EMIT(&cursor, la_t3, la_t3, la_t2);
    FT_LA_OR_EMIT(&cursor, la_t0, la_t0, la_t3);

    if (self_mask) {
        /* If the left string contains every valid right-hand lane, each
         * lane matches itself. Otherwise later repeated bytes may match. */
        FT_LA_OR_EMIT(&cursor, la_t3, la_t0, la_zero);
        FT_LA_LU12I_W_EMIT(&cursor, la_t0, 16);
        FT_LA_ADDI_D_EMIT(&cursor, la_t0, la_t0, -1);
        whole_left = cursor;
        FT_LA_BEQZ_EMIT(&cursor, la_t2, 0);
        right_prefix = cursor;
        FT_LA_BGEU_EMIT(&cursor, la_t3, la_t1, 0);
        FT_LA_OR_EMIT(&cursor, la_t0, la_t3, la_zero);
    }
    FT_LA_VXOR_V_EMIT(&cursor, any, any, any);
    skip_empty = cursor;
    FT_LA_BEQZ_EMIT(&cursor, la_t0, 0);
    loop = cursor;
    FT_LA_ADDI_D_EMIT(&cursor, la_t0, la_t0, -1);
    if (words) {
        FT_LA_VREPLVE_H_EMIT(&cursor, equal, left, la_t0);
        FT_LA_VSEQ_H_EMIT(&cursor, equal, equal, right);
    } else {
        FT_LA_VREPLVE_B_EMIT(&cursor, equal, left, la_t0);
        FT_LA_VSEQ_B_EMIT(&cursor, equal, equal, right);
    }
    FT_LA_VOR_V_EMIT(&cursor, any, any, equal);
    FT_LA_BNEZ_EMIT(&cursor, la_t0, loop - cursor);
    *skip_empty = FT_LA_BEQZ(la_t0, cursor - skip_empty);

    if (words) {
        FT_LA_VMSKLTZ_H_EMIT(&cursor, any, any);
    } else {
        FT_LA_VMSKLTZ_B_EMIT(&cursor, any, any);
    }
    FT_LA_VPICKVE2GR_WU_EMIT(&cursor, la_t0, any, 0);
    if (self_mask) {
        *whole_left = FT_LA_BEQZ(la_t2, cursor - whole_left);
        *right_prefix = FT_LA_BGEU(la_t3, la_t1, cursor - right_prefix);
    }
    /* Mask out invalid right-hand lanes. An INT32_MIN length saturates to
     * the lane count, like every unsigned magnitude at least that large. */
    FT_LA_SLTUI_EMIT(&cursor, la_t3, la_t1, lanes);
    FT_LA_SLLI_D_EMIT(&cursor, la_t2, la_t2, 7);
    FT_LA_SLLI_D_EMIT(&cursor, la_t4, la_t3, 6);
    FT_LA_OR_EMIT(&cursor, la_t2, la_t2, la_t4);
    FT_LA_ADDI_D_EMIT(&cursor, la_t3, la_t3, -1);
    FT_LA_ORI_EMIT(&cursor, la_t4, la_zero, 1);
    FT_LA_SLL_D_EMIT(&cursor, la_t4, la_t4, la_t1);
    FT_LA_ADDI_D_EMIT(&cursor, la_t4, la_t4, -1);
    FT_LA_OR_EMIT(&cursor, la_t3, la_t3, la_t4);
    FT_LA_AND_EMIT(&cursor, la_t0, la_t0, la_t3);

    FT_LA_SLTU_EMIT(&cursor, la_t3, la_zero, la_t0);
    FT_LA_OR_EMIT(&cursor, la_t2, la_t2, la_t3);
    FT_LA_ANDI_EMIT(&cursor, la_t3, la_t0, 1);
    FT_LA_SLLI_D_EMIT(&cursor, la_t3, la_t3, 11);
    FT_LA_OR_EMIT(&cursor, la_t2, la_t2, la_t3);
    FT_LA_X86MTFLAG_EMIT(&cursor, la_t2, 0x3f);
    if (index_result) {
        /* Use the lane count as the index of an empty match mask. */
        if (words) {
            FT_LA_ORI_EMIT(&cursor, la_t0, la_t0, 0x100);
        } else {
            FT_LA_LU12I_W_EMIT(&cursor, la_t1, 16);
            FT_LA_OR_EMIT(&cursor, la_t0, la_t0, la_t1);
        }
        FT_LA_CTZ_W_EMIT(&cursor, ft_gpr(rcx_index), la_t0);
    } else {
        FT_LA_VXOR_V_EMIT(&cursor, ft_xmm(0), ft_xmm(0), ft_xmm(0));
        FT_LA_VINSGR2VR_W_EMIT(&cursor, ft_xmm(0), la_t0, 0);
    }
    *out = cursor;
    return cursor - start;
}
#endif

static int ft_emit_latu_pcmp_helper(uint32_t **out,
                                    const FastTemplateFields *fields,
                                    target_ulong pc, void *func,
                                    bool explicit_length, bool index_result)
{
    uint32_t *start = *out;
    int dst = ft_modrm_reg_index(fields);
    int src = ft_modrm_rm_index(fields);
    bool memory = fields->modrm_mod != 3;
    uint32_t ctrl = (uint32_t)fields->imm;
    int first_gpr = 0;

    if (dst >= XMM_NUM || fields->imm < 0 || fields->imm > 0xff ||
        (!memory && src >= XMM_NUM)) {
        return 0;
    }
#if defined(TARGET_X86_64) && !defined(QUICKTRANS_LATU_I386)
    /* The hard-FPU helper path also saves x87 tags, stack and MMX state. */
    if (explicit_length &&
        ((!option_soft_fpu && !(ctrl & ~0x81u)) ||
         (!index_result && ((ctrl & ~0x80u) == 1 ||
          ((ctrl & ~0x80u) == 0 && !memory && dst == src)))) &&
        (fields->rex < 0 || !(fields->rex & 8))) {
        return ft_emit_latu_pcmpestr_equal_any(out, fields, pc, index_result);
    }
    if (!explicit_length && !(ctrl & ~0x81u)) {
        return ft_emit_latu_pcmpistr_any(out, fields, pc, index_result);
    }
#endif
    if (memory) {
        int addr;
        if (!ft_emit_rip_or_mem_addr(out, fields, pc, &addr)) {
            return 0;
        }
        /* Complete the guest read before changing the host stack. */
        FT_LA_VLD_EMIT(out, ft_vscratch, addr,
                       ft_mem_access_offset(fields, addr));
        FT_LA_ADDI_D_EMIT(out, la_sp, la_sp, -16);
        FT_LA_VST_EMIT(out, ft_vscratch, la_sp, 0);
    }
    if (explicit_length && fields->rex >= 0 && (fields->rex & 8)) {
        ctrl |= 1u << 8;
    }
    ft_emit_helper_prologue(out);
    ft_emit_cpu_env_ptr(out, la_a0);
    ft_emit_xmm_env_addr(out, la_a1, dst);
    if (memory) {
        FT_LA_OR_EMIT(out, la_a2, la_sp, la_zero);
    } else {
        ft_emit_xmm_env_addr(out, la_a2, src);
    }
    ft_emit_li64(out, la_a3, ctrl);
    ft_emit_host_call(out, func, 0x7);

    /* Only the index variants write a GPR (ECX).  All other preserved
     * mappings retain their input values across the C helper call. */
    while (first_gpr < 8 && ft_gpr(first_gpr) == la_s0 + first_gpr) {
        ++first_gpr;
    }
    ft_emit_helper_epilogue_gprs(out, first_gpr);
    if (index_result && rcx_index < first_gpr) {
        ft_emit_load_env(out, ft_gpr(rcx_index),
                         lsenv_offset_of_gpr(lsenv, rcx_index),
                         FT_LA_OPCODE_LD_D);
    }
    if (memory) {
        FT_LA_ADDI_D_EMIT(out, la_sp, la_sp, 16);
    }
    return *out - start;
}
#endif

#if !defined(QUICKTRANS_LATU) || defined(CONFIG_SOFTMMU)
static void ft_emit_env_field_addr(uint32_t **out, int dst, int offset)
{
#ifdef CONFIG_SOFTMMU
    int env_reg = la_a5;
#else
    int env_reg = ft_scratch_avoid3(dst, -1, -1);
#endif
    ft_emit_cpu_env_ptr(out, env_reg);
    ft_emit_li64(out, dst, (uint64_t)(int64_t)offset);
    FT_LA_ADD_D_EMIT(out, dst, env_reg, dst);
}

static int ft_emit_lats_pcmp_helper(uint32_t **out,
                                    const FastTemplateFields *fields,
                                    target_ulong pc, void *func,
                                    bool explicit_length)
{
    uint32_t *start = *out;
    bool static_context;
    uint32_t ctrl = (uint32_t)fields->imm;
    int dst = ft_modrm_reg_index(fields);
    int src_xmm = -1;

    if (dst >= XMM_NUM || fields->imm < 0 || fields->imm > 0xff) {
        return 0;
    }

    if (fields->modrm_mod == 3) {
        src_xmm = ft_modrm_rm_index(fields);
        if (src_xmm >= XMM_NUM) {
            return 0;
        }
    } else {
        int addr;

        if (!ft_emit_rip_or_mem_addr(out, fields, pc, &addr)) {
            return 0;
        }
        /* Stage memory operand in env->temp128 so neither guest XMMs nor
         * caller-saved vscratch ($f8) need preservation across the C call. */
        FT_LA_VLD_EMIT(out, ft_vscratch, addr,
                       ft_mem_access_offset(fields, addr));
        ft_emit_env_field_addr(out, la_a2, offsetof(CPUX86State, temp128));
        FT_LA_VST_EMIT(out, ft_vscratch, la_a2, 0);
    }

    if (explicit_length && fields->rex >= 0 && (fields->rex & 8)) {
        ctrl |= 1u << 8;
    }
    static_context = ft_emit_default_helper_prologue(out, true);
    ft_emit_cpu_env_ptr(out, la_a0);
    ft_emit_xmm_env_addr(out, la_a1, dst);
    if (src_xmm >= 0) {
        ft_emit_xmm_env_addr(out, la_a2, src_xmm);
    } else {
        ft_emit_env_field_addr(out, la_a2, offsetof(CPUX86State, temp128));
    }
    ft_emit_li64(out, la_a3, ctrl);
    ft_emit_default_helper_call(out, func, 0x7, static_context);
    ft_emit_default_helper_epilogue(out, static_context, true);
    return *out - start;
}
#endif

static int ft_emit_call_pcmpistri_helper(uint32_t **out,
                                         const FastTemplateFields *fields,
                                         target_ulong pc)
{
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    return ft_emit_latu_pcmp_helper(out, fields, pc,
                                    (void *)helper_pcmpistri_xmm,
                                    false, true);
#else
    return ft_emit_lats_pcmp_helper(out, fields, pc,
                                    (void *)helper_pcmpistri_xmm, false);
#endif
}

static int ft_emit_call_pcmpistrm_helper(uint32_t **out,
                                         const FastTemplateFields *fields,
                                         target_ulong pc)
{
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    return ft_emit_latu_pcmp_helper(out, fields, pc,
                                    (void *)helper_pcmpistrm_xmm,
                                    false, false);
#else
    return ft_emit_lats_pcmp_helper(out, fields, pc,
                                    (void *)helper_pcmpistrm_xmm, false);
#endif
}

static int ft_emit_call_pcmpestrm_helper(uint32_t **out,
                                         const FastTemplateFields *fields,
                                         target_ulong pc)
{
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
    return ft_emit_latu_pcmp_helper(out, fields, pc,
                                    (void *)helper_pcmpestrm_xmm,
                                    true, false);
#else
    return ft_emit_lats_pcmp_helper(out, fields, pc,
                                    (void *)helper_pcmpestrm_xmm, true);
#endif
}

#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU) && defined(TARGET_X86_64) && !defined(QUICKTRANS_LATU_I386)
/* PCMPESTRI, positive unsigned-word ranges with a least-significant index.
 * REX.W selects signed 64-bit explicit lengths. The two's-complement
 * magnitude of INT64_MIN remains a large unsigned value, so it saturates. */
static void ft_emit_pcmpestri_word_ranges(uint32_t **out, int ranges, int text)
{
    uint32_t *end_ranges[4];
    int lower = ft_vscratch, upper = ft_vscratch + 1, hits = ft_vscratch + 2;
    int index = ft_gpr(rcx_index);

    FT_LA_SRAI_D_EMIT(out, la_t4, ft_gpr(rax_index), 63);
    FT_LA_XOR_EMIT(out, la_t0, ft_gpr(rax_index), la_t4);
    FT_LA_SUB_D_EMIT(out, la_t0, la_t0, la_t4);
    FT_LA_SRAI_D_EMIT(out, la_t4, ft_gpr(rdx_index), 63);
    FT_LA_XOR_EMIT(out, la_t1, ft_gpr(rdx_index), la_t4);
    FT_LA_SUB_D_EMIT(out, la_t1, la_t1, la_t4);

    FT_LA_VXOR_V_EMIT(out, hits, hits, hits);
    for (int pair = 0; pair < 4; ++pair) {
        FT_LA_SLTUI_EMIT(out, la_t4, la_t0, 2 * pair + 2);
        end_ranges[pair] = *out;
        FT_LA_BNEZ_EMIT(out, la_t4, 0);
        FT_LA_VREPLVEI_H_EMIT(out, lower, ranges, 2 * pair);
        FT_LA_VREPLVEI_H_EMIT(out, upper, ranges, 2 * pair + 1);
        FT_LA_VSLE_HU_EMIT(out, lower, lower, text);
        FT_LA_VSLE_HU_EMIT(out, upper, text, upper);
        FT_LA_VAND_V_EMIT(out, lower, lower, upper);
        FT_LA_VOR_V_EMIT(out, hits, hits, lower);
    }
    for (int pair = 0; pair < 4; ++pair) {
        ft_patch_branch_to(end_ranges[pair], FT_BRANCH_BNEZ, la_t4, la_zero, *out);
    }
    FT_LA_VMSKLTZ_H_EMIT(out, hits, hits);
    FT_LA_VPICKVE2GR_WU_EMIT(out, index, hits, 0);

    /* SF/ZF reflect whether either length fills the whole register. */
    FT_LA_SLTUI_EMIT(out, la_t2, la_t0, 8);
    FT_LA_SLTUI_EMIT(out, la_t3, la_t1, 8);
    FT_LA_SLLI_D_EMIT(out, la_t2, la_t2, 7);
    FT_LA_SLLI_D_EMIT(out, la_t4, la_t3, 6);
    FT_LA_OR_EMIT(out, la_t2, la_t2, la_t4);

    /* Keep only valid text lanes. A full-length source uses all bits. */
    FT_LA_ADDI_D_EMIT(out, la_t3, la_t3, -1);
    FT_LA_ORI_EMIT(out, la_t4, la_zero, 1);
    FT_LA_SLL_D_EMIT(out, la_t4, la_t4, la_t1);
    FT_LA_ADDI_D_EMIT(out, la_t4, la_t4, -1);
    FT_LA_OR_EMIT(out, la_t3, la_t3, la_t4);
    FT_LA_AND_EMIT(out, index, index, la_t3);

    FT_LA_SLTU_EMIT(out, la_t3, la_zero, index);
    FT_LA_OR_EMIT(out, la_t2, la_t2, la_t3);
    FT_LA_ANDI_EMIT(out, la_t3, index, 1);
    FT_LA_SLLI_D_EMIT(out, la_t3, la_t3, 11);
    FT_LA_OR_EMIT(out, la_t2, la_t2, la_t3);
    FT_LA_X86MTFLAG_EMIT(out, la_t2, 0x3f);
    FT_LA_ORI_EMIT(out, index, index, 0x100);
    FT_LA_CTZ_W_EMIT(out, index, index);
}
#endif

static int ft_emit_call_pcmpestri_helper(uint32_t **out,
                                         const FastTemplateFields *fields,
                                         target_ulong pc)
{
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
#if defined(TARGET_X86_64) && !defined(QUICKTRANS_LATU_I386)
    /* Equal-any with identical operands matches byte zero whenever both
     * explicit strings are nonempty. EAX and EDX supply signed lengths. */
    if ((fields->imm & ~0x80) == 0 && fields->modrm_mod == 3 &&
        (fields->rex < 0 || !(fields->rex & 8)) &&
        ft_modrm_reg_index(fields) == ft_modrm_rm_index(fields)) {
        uint32_t *begin = *out;
        int index = ft_gpr(rcx_index);

        /* |length| < 16 iff unsigned(length + 15) < 31 modulo 2^32. */
        FT_LA_ADDI_W_EMIT(out, la_t0, ft_gpr(rax_index), 15);
        FT_LA_ADDI_W_EMIT(out, la_t1, ft_gpr(rdx_index), 15);
        FT_LA_SLTUI_EMIT(out, la_t0, la_t0, 31);
        FT_LA_SLTUI_EMIT(out, la_t1, la_t1, 31);
        FT_LA_SLLI_D_EMIT(out, la_t0, la_t0, 7);
        FT_LA_SLLI_D_EMIT(out, la_t1, la_t1, 6);
        FT_LA_OR_EMIT(out, la_t0, la_t0, la_t1);
        FT_LA_ADDI_W_EMIT(out, la_t1, ft_gpr(rax_index), 0);
        FT_LA_ADDI_W_EMIT(out, la_t2, ft_gpr(rdx_index), 0);
        FT_LA_SLTU_EMIT(out, la_t1, la_zero, la_t1);
        FT_LA_SLTU_EMIT(out, la_t2, la_zero, la_t2);
        FT_LA_AND_EMIT(out, la_t1, la_t1, la_t2);
        FT_LA_OR_EMIT(out, la_t0, la_t0, la_t1);
        FT_LA_SLLI_D_EMIT(out, la_t2, la_t1, 11);
        FT_LA_OR_EMIT(out, la_t0, la_t0, la_t2);
        FT_LA_X86MTFLAG_EMIT(out, la_t0, 0x3f);
        FT_LA_XORI_EMIT(out, index, la_t1, 1);
        FT_LA_SLLI_D_EMIT(out, index, index, 4);
        return *out - begin;
    }
    if ((fields->imm & ~0x80) == 0x25 && fields->modrm_mod == 3 &&
        fields->rex >= 0 && (fields->rex & 8)) {
        int left = ft_modrm_reg_index(fields), right = ft_modrm_rm_index(fields);
        if (left < XMM_NUM && right < XMM_NUM) {
            uint32_t *begin = *out;
            ft_emit_pcmpestri_word_ranges(out, ft_xmm(left), ft_xmm(right));
            return *out - begin;
        }
    }
#endif
    return ft_emit_latu_pcmp_helper(out, fields, pc,
                                    (void *)helper_pcmpestri_xmm,
                                    true, true);
#else
    return ft_emit_lats_pcmp_helper(out, fields, pc,
                                    (void *)helper_pcmpestri_xmm, true);
#endif
}
