/*
 * SPDX-FileCopyrightText: 2026 LATX Project Authors
 *
 * SPDX-License-Identifier: MIT
 */

/* TB exit, direct-link, and branch metadata emit helpers. */

typedef struct FastJccDirectExitLayout {
    int first_jmp_align;
    int exit0;
    int exit1;
    int total;
} FastJccDirectExitLayout;

typedef struct FastTuDirectEmitStats {
    uint64_t jcc_candidates;
    uint64_t jcc_ineligible;
    uint64_t jcc_emitted;
    uint64_t jcc_emit_fail;
    uint64_t jmp_candidates;
    uint64_t jmp_ineligible;
    uint64_t jmp_emitted;
    uint64_t jmp_emit_fail;
} FastTuDirectEmitStats;

static FastTuDirectEmitStats ft_tu_direct_emit_stats;

static void ft_tu_direct_emit_stats_dump(void)
{
    fprintf(stderr,
            "[FT-TU-DIRECT-STATS] emit "
            "jcc_candidates=%" PRIu64 " jcc_ineligible=%" PRIu64
            " jcc_emitted=%" PRIu64 " jcc_emit_fail=%" PRIu64
            " jmp_candidates=%" PRIu64 " jmp_ineligible=%" PRIu64
            " jmp_emitted=%" PRIu64 " jmp_emit_fail=%" PRIu64 "\n",
            ft_tu_direct_emit_stats.jcc_candidates,
            ft_tu_direct_emit_stats.jcc_ineligible,
            ft_tu_direct_emit_stats.jcc_emitted,
            ft_tu_direct_emit_stats.jcc_emit_fail,
            ft_tu_direct_emit_stats.jmp_candidates,
            ft_tu_direct_emit_stats.jmp_ineligible,
            ft_tu_direct_emit_stats.jmp_emitted,
            ft_tu_direct_emit_stats.jmp_emit_fail);
}

static bool ft_tu_direct_stats_enabled(void)
{
#ifdef CONFIG_LATX_DEBUG
    static bool initialized;
    static bool enabled;

    if (!initialized) {
        enabled = getenv("LATX_FT_TU_DIRECT_STATS") != NULL;
        if (enabled) {
            atexit(ft_tu_direct_emit_stats_dump);
        }
        initialized = true;
    }
    return enabled;
#else
    return false;
#endif
}

static void ft_prepare_direct_link_exit(TranslationBlock *tb, uint32_t *out,
                                        int succ_id,
                                        target_ulong exit_target);

static bool ft_tu_mode_enabled(void)
{
#ifdef QUICKTRANS_LATU
    static bool initialized;
    static bool enabled;

    if (!initialized) {
        const char *value = getenv("LATX_TU");

        enabled = value && value[0] && strcmp(value, "0");
        initialized = true;
    }
    return enabled;
#else
#ifdef QUICKTRANS_LATS_SPLIT_TB_ABI
    return jit_tu_enabled();
#else
    return option_tu != 0;
#endif
#endif
}

static int ft_code_accl_padding(uintptr_t tb_base, int counter, int ninst)
{
    int offset;
    int padding = 0;

    if (!qemu_icache_linesize || ninst >= (qemu_icache_linesize >> 2)) {
        return 0;
    }

    offset = (tb_base + ((uintptr_t)counter << 2)) &
             (qemu_icache_linesize - 1);
    while (offset > qemu_icache_linesize - (ninst << 2)) {
        padding++;
        ninst--;
    }

    return padding;
}

static FastJccDirectExitLayout ft_jcc_direct_exit_layout(uintptr_t tb_base,
                                                         int start_ir2)
{
    FastJccDirectExitLayout layout;
    int cur = 0;

    cur++; /* bne cond, zero, taken_exit */
    layout.first_jmp_align = cur;

    cur += ft_code_accl_padding(tb_base, start_ir2 + cur, 2);
    layout.exit0 = cur;
    cur += 2; /* pcaddu18i + jirl ret_id_0 */

    cur += ft_code_accl_padding(tb_base, start_ir2 + cur, 2);
    layout.exit1 = cur;
    cur += 2; /* pcaddu18i + jirl ret_id_1 */

    layout.total = cur;
    return layout;
}

static target_ulong ft_exit_target_pc(target_ulong pc)
{
#if defined(CONFIG_LATX_KZT)
    return (target_ulong)kzt_get_alternate_pc((uintptr_t)pc);
#else
    return pc;
#endif
}

#ifndef QUICKTRANS_LATU
static bool ft_debug_jcc_enabled(void)
{
#ifdef CONFIG_LATX_DEBUG
    static bool initialized;
    static bool enabled;

    if (!initialized) {
        enabled = getenv("LATX_FT_DEBUG_JCC") != NULL;
        initialized = true;
    }
    return enabled;
#else
    return false;
#endif
}

/*
 * LATS TB linking patches the fixed "b 2; nop" pair at jmp_insn_offset in
 * both linux-user and system mode.  The current TB address must be in a6
 * before that pair so the unlinked context-switch path sees the same layout
 * and state as the legacy translator.
 */
static void ft_emit_lats_tb_addr(uint32_t **out, TranslationBlock *tb)
{
    int64_t offset = ((intptr_t)tb - (intptr_t)*out) >> 2;

    if (int32_in_int20(offset)) {
        FT_LA_PCADDI_EMIT(out, la_a6, offset);
    } else if (split_tb_base_ok()) {
        ft_emit_li32_two(out, la_a6, (uint32_t)(uintptr_t)tb);
        FT_LA_LU32I_D_EMIT(out, la_a6, 0);
    } else {
        /* The normal system allocator uses one of the two compact forms. */
        ft_emit_li64(out, la_a6, (uintptr_t)tb);
    }
}

static void ft_emit_lats_static_jump(uint32_t **out, ADDR target,
                                     int scratch_reg)
{
    int64_t offset = ((intptr_t)target - (intptr_t)*out) >> 2;

    if (option_large_code_cache && !int32_in_int26(offset)) {
        int64_t upper = ((offset + (1 << 15)) >> 16) & 0xfffff;
        int16_t lower = offset;

        FT_LA_PCADDU18I_EMIT(out, scratch_reg, upper);
        FT_LA_JIRL_EMIT(out, la_zero, scratch_reg, lower);
    } else {
        FT_LA_B_EMIT(out, offset);
    }
}

static void ft_emit_lats_static_call(uint32_t **out, ADDR target,
                                     int scratch_reg, bool patchable)
{
    int64_t offset = ((intptr_t)target - (intptr_t)*out) >> 2;

    if (option_large_code_cache && !int32_in_int26(offset)) {
        int64_t upper = ((offset + (1 << 15)) >> 16) & 0xfffff;
        int16_t lower = offset;

        FT_LA_PCADDU18I_EMIT(out, scratch_reg, upper);
        FT_LA_JIRL_EMIT(out, la_ra, scratch_reg, lower);
    } else {
        FT_LA_BL_EMIT(out, offset);
        if (patchable) {
            /* TB link/unlink saves and restores an eight-byte slot.
             * Fixed helper calls use the legacy one-instruction BL. */
            FT_LA_NOP_EMIT(out);
        }
    }
}

static int ft_emit_tu_indirect_dispatch_exit(TranslationBlock *tb,
                                             uint32_t **out, int target_reg,
                                             int scratch_reg);

#if defined(CONFIG_SOFTMMU) && defined(QUICKTRANS_LATS_SPLIT_TB_ABI)
static ADDR ft_lats_cp_check_target(TranslationBlock *tb, int succ_id,
                                    bool check2page, bool check_interrupt)
{
#define FT_CP_OFF_NORM(n, page, mmu) { \
    offsetof(latx_sc_table_t, cp_check_##n##_##page##_##mmu), \
    offsetof(latx_sc_table_t, cp_check_##n##_##page##_##mmu##_intcheck), \
}
#define FT_CP_OFF_PTW(n, page, mmu) { \
    offsetof(latx_sc_table_t, cp_check_ptw_##n##_##page##_##mmu), \
    offsetof(latx_sc_table_t, cp_check_ptw_##n##_##page##_##mmu##_intcheck), \
}
#define FT_CP_OFF_PAGE(page, mmu) { \
    { FT_CP_OFF_NORM(n0, page, mmu), FT_CP_OFF_NORM(n1, page, mmu) }, \
    { FT_CP_OFF_PTW(n0, page, mmu),  FT_CP_OFF_PTW(n1, page, mmu) }, \
}
    static const uint16_t cp_off[2][2][2][2][2] = {
        { FT_CP_OFF_PAGE(p0, mmu_knosmap), FT_CP_OFF_PAGE(p01, mmu_knosmap) },
        { FT_CP_OFF_PAGE(p0, mmu_user),    FT_CP_OFF_PAGE(p01, mmu_user) },
    };
#undef FT_CP_OFF_PAGE
#undef FT_CP_OFF_PTW
#undef FT_CP_OFF_NORM

    CPUState *cpu = current_cpu;
    CPUArchState *env = cpu ? cpu->env_ptr : NULL;
    int mtcc_id = env ? curr_mtcc(env) : 0;
    int cpl3 = (tb->flags & HF_CPL_MASK) == 3 ? 1 : 0;
    int canptw = ((tb->flags & HF_HAMT_EN_MASK) && option_fast_itlb_ptw) ? 1 : 0;
    uint16_t field_off = cp_off[cpl3][check2page ? 1 : 0][canptw]
                               [succ_id ? 1 : 0][check_interrupt ? 1 : 0];
    ADDR base = *(const uint64_t *)((const uint8_t *)&latx_sc_table[mtcc_id] +
                                    field_off);

    return base + lsenv->tr_data->tcg_region_offset[mtcc_id];
}

/* The shared mapping check takes the source TB in a6 and the
 * destination's fast-iTLB entry in a0. A mismatch goes to the dispatcher. */
static void ft_emit_lats_page_check(TranslationBlock *tb, uint32_t **out,
                                    int succ_id, target_ulong target,
                                    bool check_two, bool check_interrupt)
{
    bool inline_p0 = !check_two && option_link_opt && cp_inline_p0();
    /* As in the legacy p0 check, a pending IRQ forces a tag mismatch. */
    bool merged = check_interrupt && cp_inline_p0_merged_check() &&
                  !(tb->cflags & CF_USE_ICOUNT);
    FastBranchLabel hit = { 0 }, slow = { 0 };
    FastBranchFixup hit_branch, pending_branch;

    if (inline_p0 && check_interrupt) {
        int pending = (int)offsetof(X86CPU, neg.icount_decr.u32) -
                      (int)offsetof(X86CPU, env);
        ft_emit_load_env(out, la_a3, pending, FT_LA_OPCODE_LD_W);
    }
    int slot = FAST_ITLB_INDEX(target) * sizeof(fast_itlb_entry_t);
    if (option_pcid_cache) {
        int root = (tb->flags & HF_CPL_MASK) ? offsetof(CPUX86State, pcid_itlb_user) :
                                              offsetof(CPUX86State, pcid_itlb_kernel);
        ft_emit_load_env(out, la_a0, root,
                         FT_LA_OPCODE_LD_D);
        FT_LA_LDPTR_D_EMIT(out, la_a0, la_a0, slot >> 2);
    } else {
        int bank = (tb->flags & HF_CPL_MASK) ? offsetof(ArchCPU, neg.itlb_user) :
                                              offsetof(ArchCPU, neg.itlb_knosmap);
        int offset = bank -
                     (int)offsetof(ArchCPU, env) + slot;
        if (ft_la_fits_simm(offset >> 2, 14)) {
            FT_LA_LDPTR_D_EMIT(out, la_a0, la_s0, offset >> 2);
        } else {
            ft_emit_li64(out, la_a1, (uint64_t)(int64_t)offset);
            FT_LA_LDX_D_EMIT(out, la_a0, la_s0, la_a1);
        }
    }

    if (inline_p0) {
        /* Keep a6 in the linker's format for both the hit and slow exits. */
        FT_LA_OR_EMIT(out, la_a2, la_a6, la_zero);
        if (split_tb_base_ok()) {
            FT_LA_LU32I_D_EMIT(out, la_a2, SPLIT_TB_BASE >> 32);
        }
        if (hamt_enabled() && hamt_mode_dmw()) {
            FT_LA_LU52I_D_EMIT(out, la_a2, la_a2, -0x700);
        }
        FT_LA_LD_D_EMIT(out, la_a2, la_a2,
                        TB_NEXT_DATA_OFF(page_addr_cache[0], succ_id));
        if (merged) {
            FT_LA_OR_EMIT(out, la_a2, la_a2, la_a3);
        } else if (check_interrupt) {
            ft_emit_branch_placeholder(out, &pending_branch, FT_BRANCH_BLT,
                                       la_a3, la_zero, &slow);
        }
        ft_emit_branch_placeholder(out, &hit_branch, FT_BRANCH_BEQ,
                                   la_a2, la_a0, &hit);
        ft_bind_branch_label(&slow, *out);
        if (check_interrupt && !merged) {
            ft_resolve_branch_fixup(&pending_branch);
        }
    }

    ADDR entry = ft_lats_cp_check_target(tb, succ_id, check_two, check_interrupt);
    ft_emit_lats_static_call(out, entry, la_a5, false);
    ft_emit_lats_tb_addr(out, tb);
    if (inline_p0) {
        ft_bind_branch_label(&hit, *out);
        ft_resolve_branch_fixup(&hit_branch);
    }
}
#endif

static void ft_emit_lats_direct_link_exit(TranslationBlock *tb,
                                          uint32_t **out, int succ_id,
                                          target_ulong target,
                                          int scratch_reg, bool force_irq_check)
{
    uintptr_t off;
    ADDR cs_target = ft_context_switch_retn_target(succ_id);

    target = ft_exit_target_pc(target);
    tb->next_pc[succ_id] = target;
#ifdef CONFIG_SOFTMMU
    if (tb->cs_base && !(tb->flags & HF_CS64_MASK)) {
        /* The dispatcher adds CS.base to EIP. Direct targets above are
         * linear addresses, including the fall-through after XLAT. */
        ft_emit_li64(out, la_a5, (uint32_t)(target - tb->cs_base));
        ft_emit_tu_indirect_dispatch_exit(tb, out, la_a5, la_a6);
        return;
    }
    if (tb->flags & HF_INHIBIT_IRQ_MASK) {
        ft_emit_li64(out, la_a5, target);
        ft_emit_tu_indirect_dispatch_exit(tb, out, la_a5, la_a6);
        return;
    }
    bool cross_page = ((target ^ tb->pc) & TARGET_PAGE_MASK) != 0;
    bool near_end = ((target ^ (target + 16)) & TARGET_PAGE_MASK) != 0;
    bool checked = false;
#if defined(QUICKTRANS_LATS_SPLIT_TB_ABI)
    unsigned cpl = tb->flags & HF_CPL_MASK;
    /* AOT skips kernel Quicktrans blocks and regenerates user TU code.
     * Keep the checked exits in runtime code, outside AOT translation. */
    bool runtime_exit = !option_aot_save ||
                        (!in_aot_translate && (cpl == 0 || aot_tu_enabled()));
    checked = (cross_page || near_end) && (cpl == 0 || cpl == 3) &&
              (tb->flags & HF_CS64_MASK) && option_fast_itlb &&
              (!cross_page || cp_check()) && (!near_end || cp_tb_check()) &&
              runtime_exit && !ft_tu_mode_enabled() &&
              !(tb->bool_flags & (IS_AOT_TB | IS_TU_TB));
#endif
    bool check_interrupt = force_irq_check || !latxs_check_interrupt_at_block_end() ||
                           target <= tb->pc ||
                           (!(tb->flags & HF_CPL_MASK) && succ_id == 1);
    if (!lsenv->tr_data->can_link || ((cross_page || near_end) && !checked)) {
        tb->jmp_reset_offset[succ_id] = TB_JMP_OFFSET_INVALID;
        tb->jmp_insn_offset[succ_id] = TB_JMP_OFFSET_INVALID;
        ft_emit_li64(out, la_a1, target);
        ft_emit_store_env(out, la_a1, lsenv_offset_of_eip(lsenv),
                          FT_LA_OPCODE_ST_D);
        if (lsenv->tr_data->can_link && intb_link_enable()) {
            FastBranchLabel pending_lookup = { 0 };
            FastBranchFixup irq_lookup;

            if (check_interrupt) {
                int offset = (int)offsetof(X86CPU, neg.icount_decr.u32) -
                             (int)offsetof(X86CPU, env);
                ft_emit_load_env(out, la_a5, offset, FT_LA_OPCODE_LD_W);
                ft_emit_branch_placeholder(out, &irq_lookup, FT_BRANCH_BLT,
                                           la_a5, la_zero, &pending_lookup);
            }
            ft_emit_lats_tb_addr(out, tb);
            ft_emit_lats_static_jump(out, ft_intb_lookup_target(tb, false),
                                     la_a5);
            if (!check_interrupt) {
                return;
            }
            ft_bind_branch_label(&pending_lookup, *out);
            ft_resolve_branch_fixup(&irq_lookup);
        }
        ft_emit_jump_epilogue(out, ft_context_switch_ret0_target(), scratch_reg);
        return;
    }
    FastBranchLabel pending = { 0 };
    FastBranchFixup irq_branch;
    if (check_interrupt && !checked) {
        int offset = (int)offsetof(X86CPU, neg.icount_decr.u32) -
                     (int)offsetof(X86CPU, env);
        ft_emit_load_env(out, la_a5, offset, FT_LA_OPCODE_LD_W);
        ft_emit_branch_placeholder(out, &irq_branch, FT_BRANCH_BLT,
                                   la_a5, la_zero, &pending);
    }
#endif
    if (!option_lazypc) {
        /*
         * t0-t7 hold mapped guest GPRs until the system epilogue saves
         * them.  The branch comparison may also live in scratch_reg.
         * Use a call-clobbered argument register for the eager PC store.
         */
        int pc_reg = la_a5;

        ft_emit_li64(out, pc_reg, target);
        ft_emit_store_env(out, pc_reg, lsenv_offset_of_eip(lsenv),
                          FT_LA_OPCODE_ST_D);
    }
    tb->jmp_target_addr[succ_id] = 0;
    tb->link_opt[succ_id] = 0;

#if defined(CONFIG_SOFTMMU) && defined(QUICKTRANS_LATS_SPLIT_TB_ABI)
    /* Async unlinking needs a patchable link slot. */
    if (checked && option_int_opt == IRQ_CHECK_ASYNC_NOTIFY && !option_link_opt) {
        check_interrupt = true;
    }
    bool bypass = checked && near_end && !cross_page && !check_interrupt;
    uint32_t *check_start = NULL;
    if (bypass) {
        if ((uintptr_t)*out & 7) {
            FT_LA_NOP_EMIT(out);
        }
        check_start = *out;
    }
#endif
    ft_emit_lats_tb_addr(out, tb);
#if defined(CONFIG_SOFTMMU) && defined(QUICKTRANS_LATS_SPLIT_TB_ABI)
    if (checked) {
        if (cross_page) {
            add_misc_flags(tb, succ_id ? MF_NTB_CROSSPAGE_1 : MF_NTB_CROSSPAGE_0);
        }
        tb->jmp_cp_data[succ_id] = 0;
        tb->int_opt[succ_id] = !check_interrupt && option_int_opt == IRQ_CHECK_ASYNC_NOTIFY;
        ft_emit_lats_page_check(tb, out, succ_id, target, near_end, check_interrupt);
    }
#endif
    /* LATS patches the two words at this address in one atomic store. */
    if ((uintptr_t)*out & 7) {
        FT_LA_NOP_EMIT(out);
    }
#if defined(CONFIG_SOFTMMU) && defined(QUICKTRANS_LATS_SPLIT_TB_ABI)
    if (bypass) {
        size_t words = *out - check_start;
        g_assert(words >= 2 && words <= TB_JMP_CP_DATA_OFF);
        tb->jmp_cp_data[succ_id] = TB_JMP_CP_DATA_VALID | words;
    }
#endif
    off = (uintptr_t)*out - (uintptr_t)tb->tc.ptr;
    tb->jmp_insn_offset[succ_id] = off;
    tb->jmp_reset_offset[succ_id] = off + 8;
    if (option_link_opt) {
        tb->link_opt[succ_id] = 1;
        ft_emit_lats_static_call(out, cs_target, scratch_reg, true);
    } else {
        FT_LA_B_EMIT(out, 2);
        FT_LA_NOP_EMIT(out);
        ft_emit_lats_static_jump(out, cs_target, scratch_reg);
    }
#ifdef CONFIG_SOFTMMU
    if (check_interrupt && !checked) {
        ft_bind_branch_label(&pending, *out);
        ft_resolve_branch_fixup(&irq_branch);
        ft_emit_li64(out, la_a5, target);
        ft_emit_store_env(out, la_a5, lsenv_offset_of_eip(lsenv),
                          FT_LA_OPCODE_ST_D);
        ft_emit_jump_epilogue(out, ft_context_switch_ret0_target(), la_a4);
    }
#endif
    if (ft_debug_jcc_enabled()) {
        fprintf(stderr,
                "[FT-JCC] tb=%p exit=%d code=%p next=0x%lx static=%p "
                "region=0x%zx linkoff=0x%lx\n",
                tb, succ_id, *out, (unsigned long)tb->next_pc[succ_id],
                (void *)cs_target, lsenv->tr_data->tcg_region_offset[
                    curr_mtcc(current_cpu->env_ptr)], (unsigned long)off);
    }
}
#endif

#ifdef QUICKTRANS_LATU
static FastJccDirectExitLayout ft_prepare_jcc_direct_exit(TranslationBlock *tb,
                                                          uint32_t *out)
{
    FastJccDirectExitLayout layout;
    int start_ir2;

    if (!tb) {
        return (FastJccDirectExitLayout){ 0 };
    }

    start_ir2 = ((uintptr_t)out - (uintptr_t)tb->tc.ptr) >> 2;
    layout = ft_jcc_direct_exit_layout((uintptr_t)tb->tc.ptr, start_ir2);
    tb->first_jmp_align = (start_ir2 + layout.first_jmp_align) << 2;
    tb->jmp_target_arg[0] = (start_ir2 + layout.exit0) << 2;
    tb->jmp_reset_offset[0] = tb->jmp_target_arg[0] + B_STUB_SIZE;
    tb->jmp_target_arg[1] = (start_ir2 + layout.exit1) << 2;
    tb->jmp_reset_offset[1] = tb->jmp_target_arg[1] + B_STUB_SIZE;
    return layout;
}
#endif

#ifdef CONFIG_LATX_TU
static bool ft_tu_direct_jcc_enabled(void);
#endif

/* Ordinary TB link slots accept native ordered branches. TU patches use
 * BEQ/BNE slots, so keep their existing integer predicate encoding. */
static bool ft_native_order(const TranslationBlock *tb,
                            const FastTemplateFields *f)
{
#ifdef CONFIG_LATX_TU
    if (tb && tb->s_data && ft_tu_direct_jcc_enabled()) return false;
#endif
    return f->direct_cmp_lhs_gpr >= 0 &&
           f->direct_branch_kind >= FT_DIRECT_BRANCH_LT &&
           f->direct_branch_kind <= FT_DIRECT_BRANCH_GTU;
}

static uint32_t ft_order_branch(FastDirectBranchKind kind, int lhs,
                                int rhs, int offset)
{
    switch (kind) {
    case FT_DIRECT_BRANCH_LT:  return FT_LA_BLT(lhs, rhs, offset);
    case FT_DIRECT_BRANCH_GE:  return FT_LA_BGE(lhs, rhs, offset);
    case FT_DIRECT_BRANCH_LTU: return FT_LA_BLTU(lhs, rhs, offset);
    case FT_DIRECT_BRANCH_GEU: return FT_LA_BGEU(lhs, rhs, offset);
    case FT_DIRECT_BRANCH_LE:  return FT_LA_BGE(rhs, lhs, offset);
    case FT_DIRECT_BRANCH_GT:  return FT_LA_BLT(rhs, lhs, offset);
    case FT_DIRECT_BRANCH_LEU: return FT_LA_BGEU(rhs, lhs, offset);
    case FT_DIRECT_BRANCH_GTU: return FT_LA_BLTU(rhs, lhs, offset);
    default: g_assert_not_reached();
    }
}

static int ft_float_branch_fcc(FastDirectBranchKind kind)
{
    /* FCC2 holds unordered-or-less. FCC0 holds the other predicates. */
    return kind == FT_DIRECT_BRANCH_LTU || kind == FT_DIRECT_BRANCH_GEU ? 2 : 0;
}

static uint32_t ft_jcc_branch(const TranslationBlock *tb,
                              const FastTemplateFields *fields, int lhs,
                              int rhs, bool taken_if_equal, int offset)
{
    if (ft_native_order(tb, fields)) {
        return ft_order_branch(fields->direct_branch_kind, lhs, rhs, offset);
    }
    if (fields->direct_float_xx && lhs != la_zero) {
        int fcc = ft_float_branch_fcc(fields->direct_branch_kind);
        return taken_if_equal ? FT_LA_BCEQZ(fcc, offset) : FT_LA_BCNEZ(fcc, offset);
    }
    return taken_if_equal ? FT_LA_BEQ(lhs, rhs, offset) : FT_LA_BNE(lhs, rhs, offset);
}

static int ft_emit_jcc_exit_or_self_loop(TranslationBlock *tb, uint32_t *code,
                                         uint32_t **out, target_ulong pc,
                                         const FastTemplateFields *fields,
                                         int lhs, int rhs,
                                         bool taken_if_equal)
{
#ifdef QUICKTRANS_LATU
    /* Self edges must use registered exits too: asynchronous signals break
     * these links to reach the guest signal dispatcher. A raw backward branch
     * cannot be unlinked and can defer delivery for an unbounded loop. */
    {
        uint32_t *start = *out;
        FastJccDirectExitLayout layout =
            ft_prepare_jcc_direct_exit(tb, *out);

        ft_emit_raw(out, ft_jcc_branch(tb, fields, lhs, rhs, taken_if_equal,
                                       layout.exit1));
        while (*out - start < layout.exit0) {
            FT_LA_NOP_EMIT(out);
        }
        ft_emit_jump_epilogue(out, context_switch_native_to_bt_ret_id_0,
                              la_t1);
        while (*out - start < layout.exit1) {
            FT_LA_NOP_EMIT(out);
        }
        ft_emit_jump_epilogue(out, context_switch_native_to_bt_ret_id_1,
                              la_t1);
        return *out - code;
    }
#else
    uint32_t *taken_branch;
    target_ulong next = pc + fields->size;
    target_ulong target = fields->imm64;

    if (!out || !code) {
        return 0;
    }

    taken_branch = (*out)++;
    ft_emit_lats_direct_link_exit(tb, out, 0, next, la_a4, false);
    *taken_branch = ft_jcc_branch(tb, fields, lhs, rhs, taken_if_equal,
                                  *out - taken_branch);
    ft_emit_lats_direct_link_exit(tb, out, 1, target, la_a4, false);
    return *out - code;
#endif
}

static void ft_emit_align_inst(uint32_t **out, uintptr_t base, int align,
                               uint32_t filling)
{
    int inst = ((uintptr_t)*out - base) >> 2;

    while (inst % align) {
        ft_emit_raw(out, filling);
        inst++;
    }
}

static void ft_emit_jrra_call_metadata(TranslationBlock *tb, uint32_t **out,
                                       uintptr_t base, target_ulong next_pc,
                                       bool direct_call)
{
#ifdef CONFIG_LATX_JRRA
    if (!tb) {
        return;
    }

    if (option_jr_ra_stack) {
        ft_emit_align_inst(out, base, 2, FT_LA_NOP());
#ifndef QUICKTRANS_LATS_RAS_DEST_ABI
        tb->return_target_ptr = (unsigned long *)*out;
#endif
#ifndef QUICKTRANS_LATS_SPLIT_TB_ABI
        tb->next_86_pc = next_pc;
#endif
        if (direct_call) {
            FT_LA_NOP_EMIT(out);
        } else {
            FT_LA_NOP_EMIT(out);
            FT_LA_NOP_EMIT(out);
        }
        FT_LA_GR2SCR_EMIT(out, 0, la_zero);
    }

    if (option_jr_ra) {
        ft_emit_align_inst(out, base, 2, FT_LA_NOP());
#ifndef QUICKTRANS_LATS_RAS_DEST_ABI
        tb->return_target_ptr = (unsigned long *)*out;
#endif
#ifndef QUICKTRANS_LATS_SPLIT_TB_ABI
        tb->next_86_pc = next_pc;
#endif
        FT_LA_NOP_EMIT(out);
        FT_LA_NOP_EMIT(out);
        FT_LA_NOP_EMIT(out);
        FT_LA_GR2SCR_EMIT(out, 0, la_zero);
    }
#else
    (void)tb;
    (void)out;
    (void)base;
    (void)next_pc;
    (void)direct_call;
#endif
}

static void ft_emit_tu_native_return_metadata(TranslationBlock *tb,
                                              uint32_t **out,
                                              uintptr_t base,
                                              target_ulong next_pc)
{
#ifdef CONFIG_LATX_TU
    if (!tb) {
        return;
    }

    ft_emit_align_inst(out, base, 2, FT_LA_NOP());
#ifndef QUICKTRANS_LATS_RAS_DEST_ABI
    tb->return_target_ptr = (unsigned long *)*out;
#endif
#ifndef QUICKTRANS_LATS_SPLIT_TB_ABI
    tb->next_86_pc = next_pc;
#endif
    FT_LA_NOP_EMIT(out);
    FT_LA_NOP_EMIT(out);
#else
    (void)tb;
    (void)out;
    (void)base;
    (void)next_pc;
#endif
}

static void ft_prepare_ret_indirect_goto(TranslationBlock *tb, uint32_t *code)
{
    if (!tb) {
        return;
    }

#ifdef QUICKTRANS_LATU
    tb->bool_flags |= IS_INDIRECT_JMP;
#elif defined(CONFIG_LATX_TU)
    if (tb->s_data) {
        tb->s_data->sys_eob_is_indir = 1;
    }
#ifndef QUICKTRANS_LATS_SPLIT_TB_ABI
    tb->jmp_indirect = ((uintptr_t)code - (uintptr_t)tb->tc.ptr) + 8;
#endif
#endif
}

#ifndef QUICKTRANS_LATU
static bool ft_lats_soft_ras_enabled(TranslationBlock *tb)
{
#ifdef QUICKTRANS_LATS_SPLIT_TB_ABI
    /* The host patches TP-based RAS sites, not the legacy slow-RAS layout. */
    (void)tb;
    return false;
#endif
    if (!option_soft_ras || !tb) {
        return false;
    }
#ifdef CONFIG_RAS_DISABLE_CPL0
    if (!(tb->flags & HF_CPL_MASK)) {
        return false;
    }
#endif
    return true;
}

static void ft_emit_lats_soft_ras_ptr(uint32_t **out, int reg)
{
    FT_LA_SCR2GR_EMIT(out, reg, 0);
#ifdef CONFIG_SOFTMMU
    if (hamt_enabled() && hamt_mode_dmw()) {
        FT_LA_LU52I_D_EMIT(out, reg, reg, -0x700);
    }
#endif
}

/* Keep this layout in sync with latxs_ras_link()'s CONFIG_RAS_SLOW patch. */
static void ft_emit_lats_soft_ras_push(TranslationBlock *tb, uint32_t **out,
                                       target_ulong return_pc)
{
    const int top_offset = (int)offsetof(Soft_RAS, top) -
                           (int)offsetof(Soft_RAS, stack);
    const int pc_offset = offsetof(RAS_Entry, pc);
    const int ptr_offset = offsetof(RAS_Entry, ptr);
    int ras_ptr = la_a0;
    int top = la_a1;
    int entry = la_a2;
    int guest_pc = la_a3;

    if (!ft_lats_soft_ras_enabled(tb)) {
        return;
    }

    ft_emit_li64(out, guest_pc, return_pc + tb->cs_base);
    ft_emit_lats_soft_ras_ptr(out, ras_ptr);
    FT_LA_LD_W_EMIT(out, top, ras_ptr, top_offset);
    FT_LA_ANDI_EMIT(out, top, top, RAS_SIZE - 1);
    FT_LA_ALSL_D_EMIT(out, entry, top, ras_ptr, 3);
    FT_LA_ST_D_EMIT(out, guest_pc, entry, pc_offset);

    tb->inst_ptr_offset = (uintptr_t)*out - (uintptr_t)tb->tc.ptr;
    FT_LA_B_EMIT(out, 0);
    FT_LA_NOP_EMIT(out);
    FT_LA_ST_D_EMIT(out, guest_pc, entry, ptr_offset);
    FT_LA_ADDI_D_EMIT(out, top, top, 0);
    FT_LA_ST_W_EMIT(out, top, ras_ptr, top_offset);
}

static void ft_emit_lats_soft_ras_pop(TranslationBlock *tb, uint32_t **out,
                                      int return_pc)
{
    const int top_offset = (int)offsetof(Soft_RAS, top) -
                           (int)offsetof(Soft_RAS, stack);
    const int pc_offset = offsetof(RAS_Entry, pc);
    const int ptr_offset = offsetof(RAS_Entry, ptr);
    FastBranchLabel miss = { 0 };
    FastBranchFixup pc_miss;
    FastBranchFixup ptr_miss;
#ifdef CONFIG_SOFTMMU
    FastBranchFixup interrupt_miss;
    bool check_interrupt = option_int_opt == 2 &&
                           !(tb->flags & HF_CPL_MASK);
#endif
    int ras_ptr = la_a0;
    int top = la_a1;
    int entry = la_a2;
    int expected_pc = la_a3;

    if (!ft_lats_soft_ras_enabled(tb)) {
        return;
    }

    ft_emit_lats_soft_ras_ptr(out, ras_ptr);
    FT_LA_LD_W_EMIT(out, top, ras_ptr, top_offset);
    FT_LA_ADDI_D_EMIT(out, top, top, -1);
    FT_LA_ALSL_D_EMIT(out, entry, top, ras_ptr, 3);
    FT_LA_LD_D_EMIT(out, expected_pc, entry, pc_offset);
    ft_emit_branch_placeholder(out, &pc_miss, FT_BRANCH_BNE, expected_pc,
                               return_pc, &miss);
    FT_LA_ST_W_EMIT(out, top, ras_ptr, top_offset);
#ifdef CONFIG_SOFTMMU
    if (check_interrupt) {
        const int int_offset =
            (int)offsetof(X86CPU, neg.icount_decr.u32) -
            (int)offsetof(X86CPU, env);

        ft_emit_load_env(out, expected_pc, int_offset, FT_LA_OPCODE_LD_W);
        ft_emit_branch_placeholder(out, &interrupt_miss, FT_BRANCH_BLT,
                                   expected_pc, la_zero, &miss);
    }
#endif
    FT_LA_LD_D_EMIT(out, entry, entry, ptr_offset);
    ft_emit_branch_placeholder(out, &ptr_miss, FT_BRANCH_BEQ, entry, la_zero,
                               &miss);
    FT_LA_JIRL_EMIT(out, la_zero, entry, 0);
    ft_bind_branch_label(&miss, *out);
    ft_resolve_branch_fixup(&pc_miss);
    ft_resolve_branch_fixup(&ptr_miss);
#ifdef CONFIG_SOFTMMU
    if (check_interrupt) {
        ft_resolve_branch_fixup(&interrupt_miss);
    }
#endif
}
#endif

static void ft_emit_jump_epilogue(uint32_t **out, ADDR target,
                                  int scratch_reg)
{
#ifdef QUICKTRANS_LATU
    ptrdiff_t insn_offset = ((uintptr_t)target - (uintptr_t)*out) >> 2;
    ptrdiff_t lower = (int16_t)insn_offset;
    ptrdiff_t upper = (insn_offset - lower) >> 16;

    FT_LA_PCADDU18I_EMIT(out, scratch_reg, upper);
    FT_LA_JIRL_EMIT(out, la_a0, scratch_reg, lower);
#else
#ifdef CONFIG_SOFTMMU
    /* The executing TB and the static epilogue use the same DMW alias. */
    int64_t delta = (int64_t)((uintptr_t)target - (uintptr_t)*out);

    if (!(delta & 3) && delta >= -(1 << 27) && delta < (1 << 27)) {
        FT_LA_B_EMIT(out, delta / 4);
        return;
    }

    /*
     * The static system epilogue saves all mapped guest GPRs.  Use a0 for
     * its target because the ret0 entry discards a0 before that save; t0/t1
     * are mapped to guest r8/r9 and must remain intact.
     */
    ft_emit_li64(out, la_a0, target);
    FT_LA_LU52I_D_EMIT(out, la_a0, la_a0, -0x700);
    FT_LA_JIRL_EMIT(out, la_zero, la_a0, 0);
#else
    ft_emit_li64(out, scratch_reg, target);
    FT_LA_JIRL_EMIT(out, la_a0, scratch_reg, 0);
#endif
#endif
}

static void ft_emit_far_jump_preserve_a0(uint32_t **out, ADDR target,
                                         int scratch_reg)
{
#ifdef QUICKTRANS_LATU
    ptrdiff_t insn_offset = ((uintptr_t)target - (uintptr_t)*out) >> 2;
    ptrdiff_t lower = (int16_t)insn_offset;
    ptrdiff_t upper = (insn_offset - lower) >> 16;

    FT_LA_PCADDU18I_EMIT(out, scratch_reg, upper);
    FT_LA_JIRL_EMIT(out, la_zero, scratch_reg, lower);
#else
    ft_emit_li64(out, scratch_reg, target);
    FT_LA_JIRL_EMIT(out, la_zero, scratch_reg, 0);
#endif
}

static void ft_prepare_tu_env_dispatch_exit(TranslationBlock *tb, int succ_id)
{
    if (!tb || succ_id < 0 || succ_id > 1) {
        return;
    }
#ifdef QUICKTRANS_LATU
    tb->canlink[succ_id] = LATX_CANLINK_EIP_STORED;
#else
    tb->jmp_reset_offset[succ_id] = TB_JMP_OFFSET_INVALID;
    tb->jmp_insn_offset[succ_id] = TB_JMP_OFFSET_INVALID;
#endif
}

static int ft_emit_tu_indirect_dispatch_exit(TranslationBlock *tb,
                                             uint32_t **out, int target_reg,
                                             int scratch_reg)
{
    uint32_t *start = *out;

    ft_prepare_tu_env_dispatch_exit(tb, 0);
    ft_emit_store_env(out, target_reg, lsenv_offset_of_eip(lsenv),
                      FT_LA_ST_TARGET);
#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
    if (tb->flags & HF_INHIBIT_IRQ_MASK) {
        /* Clear after successful execution, before returning to IRQ checks. */
        ft_emit_load_env(out, la_a7, ft_lsenv_offset_of_hflags(lsenv),
                         FT_LA_OPCODE_LD_WU);
        FT_LA_BSTRINS_D_EMIT(out, la_a7, la_zero,
                             HF_INHIBIT_IRQ_SHIFT, HF_INHIBIT_IRQ_SHIFT);
        ft_emit_store_env(out, la_a7, ft_lsenv_offset_of_hflags(lsenv),
                          FT_LA_OPCODE_ST_W);
    }
#endif
    ft_emit_jump_epilogue(out, ft_context_switch_ret0_target(), scratch_reg);
    return *out - start;
}

#ifndef QUICKTRANS_LATU
#ifdef CONFIG_SOFTMMU
static void ft_emit_load_env_off(uint32_t **out, int dst, int tmp,
                                 int offset, bool is_64)
{
    if (ft_offset_fits_imm12(offset)) {
        if (is_64) {
            FT_LA_LD_D_EMIT(out, dst, la_s0, offset);
        } else {
            FT_LA_LD_WU_EMIT(out, dst, la_s0, offset);
        }
        return;
    }
    ft_emit_li64(out, tmp, (uint64_t)(int64_t)offset);
    FT_LA_ADD_D_EMIT(out, tmp, la_s0, tmp);
    if (is_64) {
        FT_LA_LD_D_EMIT(out, dst, tmp, 0);
    } else {
        FT_LA_LD_WU_EMIT(out, dst, tmp, 0);
    }
}

static void ft_emit_njc_current_flags(uint32_t **out, int dst, int tmp)
{
#if defined(CONFIG_TB_FLAGS_NO_EFLAGS)
    (void)tmp;
    ft_emit_load_env_off(out, dst, la_a7, offsetof(CPUX86State, hflags), false);
#else
    ft_emit_load_env_off(out, tmp, la_a7, lsenv_offset_of_eflags(lsenv), false);
    ft_emit_li64(out, dst,
                 IOPL_MASK | TF_MASK | RF_MASK | VM_MASK | AC_MASK);
    FT_LA_AND_EMIT(out, tmp, tmp, dst);
    ft_emit_load_env_off(out, dst, la_a7, offsetof(CPUX86State, hflags), false);
    FT_LA_OR_EMIT(out, dst, dst, tmp);
#endif
}

static void ft_emit_jmp_cache_hash(uint32_t **out, int pc_reg,
                                   int tmp_reg, int hash_reg)
{
    unsigned bits = latx_jmp_cache_bits();

    switch (latx_jmp_cache_hash_mode()) {
    case LATX_JMP_CACHE_HASH_LINE:
        FT_LA_BSTRPICK_D_EMIT(out, hash_reg, pc_reg, bits - 1, 0);
        return;
    case LATX_JMP_CACHE_HASH_FULL:
        FT_LA_SRLI_D_EMIT(out, tmp_reg, pc_reg, bits);
        FT_LA_XOR_EMIT(out, tmp_reg, pc_reg, tmp_reg);
        FT_LA_BSTRPICK_D_EMIT(out, hash_reg, tmp_reg, bits - 1, 0);
        return;
    case LATX_JMP_CACHE_HASH_PAGE:
        break;
    default:
        g_assert_not_reached();
    }

    FT_LA_SRLI_D_EMIT(out, tmp_reg, pc_reg,
                      TARGET_PAGE_BITS - TB_JMP_PAGE_BITS);
    FT_LA_XOR_EMIT(out, tmp_reg, pc_reg, tmp_reg);
    if (option_table_addr) {
        FT_LA_BSTRINS_D_EMIT(out, tmp_reg, tmp_reg, TARGET_PAGE_BITS - 1,
                             TARGET_PAGE_BITS - TB_JMP_PAGE_BITS);
        FT_LA_BSTRPICK_D_EMIT(out, hash_reg, tmp_reg,
                              TARGET_PAGE_BITS + TB_JMP_CACHE_BITS -
                                  TB_JMP_PAGE_BITS - 1,
                              TARGET_PAGE_BITS - TB_JMP_PAGE_BITS);
        return;
    }
    FT_LA_BSTRPICK_D_EMIT(out, hash_reg, tmp_reg,
                          TARGET_PAGE_BITS + TB_JMP_CACHE_BITS -
                              TB_JMP_PAGE_BITS - 1,
                          TARGET_PAGE_BITS);
    FT_LA_SLLI_D_EMIT(out, hash_reg, hash_reg, TB_JMP_PAGE_BITS);
    FT_LA_BSTRINS_D_EMIT(out, hash_reg, tmp_reg, TB_JMP_PAGE_BITS - 1, 0);
}

static int ft_njc_cache_ptr_offset(const TranslationBlock *tb)
{
    if (tb && !(tb->flags & HF_CPL_MASK) &&
        (tb->flags & HF_CS64_MASK) && !tb->cs_base) {
        return lsenv_offset_of_latx_knjc_cache_ptr(lsenv);
    }
    return lsenv_offset_of_latx_njc_cache_ptr(lsenv);
}

static bool ft_emit_compact_njc_slot(const TranslationBlock *tb, uint32_t **out,
                                     int pc_reg, int entry_reg, int tmp_reg)
{
    unsigned bits = latx_jmp_cache_bits();
    LatxJmpCacheHashMode mode = latx_jmp_cache_hash_mode();
    int cache_off = ft_njc_cache_ptr_offset(tb);

    if (!option_njc_layout) {
        return false;
    }
    QEMU_BUILD_BUG_ON(sizeof(LatxNJCEntry) != 32);
    if (mode == LATX_JMP_CACHE_HASH_PAGE) {
        bits = TB_JMP_CACHE_BITS;
        FT_LA_SRLI_D_EMIT(out, entry_reg, pc_reg,
                          TARGET_PAGE_BITS - TB_JMP_PAGE_BITS);
        FT_LA_XOR_EMIT(out, tmp_reg, pc_reg, entry_reg);
        ft_emit_load_env_off(out, entry_reg, la_a7, cache_off, true);
        FT_LA_BSTRINS_D_EMIT(out, entry_reg, tmp_reg,
                             TB_JMP_PAGE_BITS + 4, 5);
        FT_LA_SRLI_D_EMIT(out, tmp_reg, tmp_reg, TARGET_PAGE_BITS);
        FT_LA_BSTRINS_D_EMIT(out, entry_reg, tmp_reg,
                             bits + 4, TB_JMP_PAGE_BITS + 5);
        return true;
    }
    if (mode == LATX_JMP_CACHE_HASH_FULL) {
        FT_LA_SRLI_D_EMIT(out, entry_reg, pc_reg, bits);
        FT_LA_XOR_EMIT(out, tmp_reg, pc_reg, entry_reg);
    } else {
        g_assert(mode == LATX_JMP_CACHE_HASH_LINE);
        tmp_reg = pc_reg;
    }
    ft_emit_load_env_off(out, entry_reg, la_a7, cache_off, true);
    FT_LA_BSTRINS_D_EMIT(out, entry_reg, tmp_reg, bits + 4, 5);
    return true;
}

static void ft_emit_inline_njc_lookup(TranslationBlock *tb, uint32_t **out,
                                      FastBranchLabel *miss,
                                      FastBranchFixup *fixups, int *fixup_nr)
{
    bool compact = latx_jmp_cache_compact_enabled() &&
                   (tb->flags & HF_CS64_MASK) && !tb->cs_base;
    int n = 0;

    /*
     * a1 holds the guest target PC and a7 is dedicated to ft_emit_load_env_off.
     * Keep t0-t7 mapped guest GPRs intact until intb_lookup or target TB.
     */
    ft_emit_njc_current_flags(out, la_a5, la_a2);
    if (compact) {
        if (!ft_emit_compact_njc_slot(tb, out, la_a1, la_a4, la_a2)) {
            ft_emit_jmp_cache_hash(out, la_a1, la_a3, la_a2);
            ft_emit_load_env_off(out, la_a4, la_a7,
                                 ft_njc_cache_ptr_offset(tb),
                                 true);
            FT_LA_SLLI_D_EMIT(out, la_a2, la_a2, 5);
            FT_LA_ADD_D_EMIT(out, la_a4, la_a2, la_a4);
        }
        /* intb_fsht_after_njc[fid] fills the saved LatxNJCEntry slot in ra. */
        FT_LA_OR_EMIT(out, la_ra, la_a4, la_zero);
        FT_LA_LD_D_EMIT(out, la_a0, la_a4, offsetof(LatxNJCEntry, tcptr));
        ft_emit_branch_placeholder(out, &fixups[n++], FT_BRANCH_BEQZ,
                                   la_a0, la_zero, miss);
        FT_LA_LD_D_EMIT(out, la_a2, la_a4, offsetof(LatxNJCEntry, pc));
        ft_emit_branch_placeholder(out, &fixups[n++], FT_BRANCH_BNE,
                                   la_a2, la_a1, miss);
        FT_LA_LD_WU_EMIT(out, la_a2, la_a4, offsetof(LatxNJCEntry, flags));
        ft_emit_branch_placeholder(out, &fixups[n++], FT_BRANCH_BNE,
                                   la_a2, la_a5, miss);
#ifdef CONFIG_LATX_TU
        if (aot_tu_enabled() && hamt_enabled() && hamt_mode_dmw() &&
            option_soft_ras && option_rastoptp &&
            option_int_opt == IRQ_CHECK_ASYNC_NOTIFY) {
            FT_LA_LD_D_EMIT(out, la_a2, la_a4,
                            offsetof(LatxNJCEntry, call_tcptr));
            ft_emit_branch_placeholder(out, &fixups[n++], FT_BRANCH_BEQZ,
                                       la_a2, la_zero, miss);
            ft_emit_branch_placeholder(out, &fixups[n++], FT_BRANCH_BNE,
                                       la_a2, la_a0, miss);
        }
#endif
        FT_LA_JIRL_EMIT(out, la_zero, la_a0, 0);
        *fixup_nr = n;
        return;
    }

    QEMU_BUILD_BUG_ON(CF_INVALID != (1U << 18));
#ifdef LATX_PCREL
    QEMU_BUILD_BUG_ON(sizeof(CPUJumpCacheEntry) != 16);
#else
    QEMU_BUILD_BUG_ON(sizeof(CPUJumpCacheEntry) != 8);
#endif
    ft_emit_jmp_cache_hash(out, la_a1, la_a3, la_a2);
    ft_emit_load_env_off(out, la_a4, la_a7,
                         lsenv_offset_of_tb_jmp_cache_ptr(lsenv), true);
#ifdef LATX_PCREL
    FT_LA_ALSL_D_EMIT(out, la_a4, la_a2, la_a4, 3);
#else
    FT_LA_ALSL_D_EMIT(out, la_a4, la_a2, la_a4, 2);
#endif
    if (!option_table_addr && hamt_enabled() && hamt_mode_dmw()) {
        FT_LA_LU52I_D_EMIT(out, la_a4, la_a4, -0x700);
    }
    FT_LA_LD_D_EMIT(out, la_a0, la_a4, offsetof(CPUJumpCacheEntry, tb));
    ft_emit_branch_placeholder(out, &fixups[n++], FT_BRANCH_BEQZ,
                               la_a0, la_zero, miss);
    if (hamt_enabled() && hamt_mode_dmw()) {
        FT_LA_LU52I_D_EMIT(out, la_a0, la_a0, -0x700);
    }
    FT_LA_LD_D_EMIT(out, la_a2, la_a0, offsetof(TranslationBlock, pc));
    ft_emit_branch_placeholder(out, &fixups[n++], FT_BRANCH_BNE,
                               la_a2, la_a1, miss);
    FT_LA_LD_WU_EMIT(out, la_a2, la_a0, offsetof(TranslationBlock, cflags));
    FT_LA_BSTRPICK_D_EMIT(out, la_a2, la_a2, 18, 18);
    ft_emit_branch_placeholder(out, &fixups[n++], FT_BRANCH_BNEZ,
                               la_a2, la_zero, miss);
    FT_LA_LD_WU_EMIT(out, la_a2, la_a0, offsetof(TranslationBlock, cs_base));
    ft_emit_load_env_off(out, la_a3, la_a7,
                         offsetof(CPUX86State, segs[R_CS].base), true);
    ft_emit_branch_placeholder(out, &fixups[n++], FT_BRANCH_BNE,
                               la_a2, la_a3, miss);
    FT_LA_LD_WU_EMIT(out, la_a2, la_a0, offsetof(TranslationBlock, flags));
    ft_emit_branch_placeholder(out, &fixups[n++], FT_BRANCH_BNE,
                               la_a2, la_a5, miss);
    FT_LA_LD_D_EMIT(out, la_a0, la_a0, offsetof(TranslationBlock, tc.ptr));
    if (hamt_enabled() && hamt_mode_dmw()) {
        FT_LA_LU52I_D_EMIT(out, la_a0, la_a0, -0x700);
    }
    FT_LA_JIRL_EMIT(out, la_zero, la_a0, 0);
    *fixup_nr = n;
}
#endif

static int ft_emit_lats_indirect_lookup_exit(TranslationBlock *tb,
                                             uint32_t **out,
                                             int target_reg,
                                             int scratch_reg,
                                             bool is_ret)
{
    uint32_t *start = *out;
#ifdef CONFIG_SOFTMMU
    FastBranchLabel interrupt = { 0 };
    FastBranchFixup interrupt_fixup;
    bool emit_inline_njc = !is_ret && tb && lsenv->tr_data->can_indir_link &&
                           (!(tb->flags & HF_CPL_MASK) || !jit_tu_requested()) &&
                           intb_link_enable() && intb_njc_enabled();

#ifdef CONFIG_LATX_PRINT
    if (option_intb_counter) {
        emit_inline_njc = false;
    }
#endif
    bool check_interrupt = (!latxs_check_interrupt_at_block_end() ||
                            option_int_opt == IRQ_CHECK_BLOCK_END ||
                            !(tb->flags & HF_CPL_MASK)) &&
                           (!is_ret || !(tb->flags & HF_CPL_MASK));
    if (tb->flags & HF_INHIBIT_IRQ_MASK) {
        return ft_emit_tu_indirect_dispatch_exit(tb, out, target_reg,
                                                 scratch_reg);
    }
#else
    (void)is_ret;
#endif

    ft_prepare_tu_env_dispatch_exit(tb, 0);
    ft_emit_store_env(out, target_reg, lsenv_offset_of_eip(lsenv),
                      FT_LA_ST_TARGET);
#if defined(QUICKTRANS_LATS_SPLIT_TB_ABI) || defined(CONFIG_SOFTMMU)
    /* Move target into a1 before check_interrupt clobbers scratch_reg. */
    if (target_reg != la_a1) {
        FT_LA_OR_EMIT(out, la_a1, target_reg, la_zero);
    }
#endif
#ifdef CONFIG_SOFTMMU
    if (check_interrupt) {
        const int int_offset =
            (int)offsetof(X86CPU, neg.icount_decr.u32) -
            (int)offsetof(X86CPU, env);

        ft_emit_load_env(out, scratch_reg, int_offset, FT_LA_OPCODE_LD_W);
        ft_emit_branch_placeholder(out, &interrupt_fixup, FT_BRANCH_BLT,
                                   scratch_reg, la_zero, &interrupt);
    }
    if (emit_inline_njc) {
        FastBranchLabel njc_miss = { 0 };
        FastBranchFixup fixups[6];
        int fixup_nr = 0;

        ft_emit_inline_njc_lookup(tb, out, &njc_miss, fixups, &fixup_nr);
        ft_bind_branch_label(&njc_miss, *out);
        for (int i = 0; i < fixup_nr; ++i) {
            ft_resolve_branch_fixup(&fixups[i]);
        }
    }
#endif
    /* intb_lookup uses a6 to identify the TB that produced this exit. */
    ft_emit_lats_tb_addr(out, tb);
#ifdef CONFIG_SOFTMMU
    {
        bool after_inline_njc = emit_inline_njc &&
                                latx_jmp_cache_compact_enabled() &&
                                option_table_addr &&
                                (tb->flags & HF_CS64_MASK) &&
                                !tb->cs_base &&
                                !intb_njc_inline_enabled() &&
                                (!(tb->flags & HF_CPL_MASK) ||
                                 !tucp_fast_fsht_check());
        if (after_inline_njc) {
            g_assert(scratch_reg != la_ra);
        }
        ft_emit_lats_static_jump(
            out, ft_intb_lookup_target(tb, after_inline_njc),
            scratch_reg);
    }
#else
    ft_emit_lats_static_jump(out, ft_intb_lookup_target(tb, false), scratch_reg);
#endif
#ifdef CONFIG_SOFTMMU
    if (check_interrupt) {
        ft_bind_branch_label(&interrupt, *out);
        ft_resolve_branch_fixup(&interrupt_fixup);
        ft_emit_jump_epilogue(out, ft_context_switch_ret0_target(),
                              scratch_reg);
    }
#endif
    return *out - start;
}
#endif

static int ft_emit_tu_ret_dispatch_or_native(TranslationBlock *tb,
                                             uint32_t **out, int target_reg,
                                             int scratch_reg)
{
    uint32_t *start = *out;

    uintptr_t rx_base =
        (uintptr_t)tcg_splitwx_to_rx(tcg_ctx->code_gen_buffer);
    uintptr_t rx_end = rx_base + tcg_ctx->code_gen_buffer_size;
    uint32_t *bltu_fallback;
    uint32_t *bgeu_fallback;
    uint32_t *fallback;

    ft_emit_li64(out, scratch_reg, rx_base);
    bltu_fallback = *out;
    FT_LA_BLTU_EMIT(out, target_reg, scratch_reg, 0);
    ft_emit_li64(out, scratch_reg, rx_end);
    bgeu_fallback = *out;
    FT_LA_BGEU_EMIT(out, target_reg, scratch_reg, 0);
    FT_LA_JIRL_EMIT(out, la_zero, target_reg, 0);

    fallback = *out;
    *bltu_fallback =
        FT_LA_BLTU(target_reg, scratch_reg, fallback - bltu_fallback);
    *bgeu_fallback =
        FT_LA_BGEU(target_reg, scratch_reg, fallback - bgeu_fallback);

    ft_emit_tu_indirect_dispatch_exit(tb, out, target_reg, scratch_reg);
    return *out - start;
}

static void ft_prepare_direct_link_exit(TranslationBlock *tb, uint32_t *out,
                                        int succ_id, target_ulong exit_target)
{
    if (!tb) {
        return;
    }

#ifdef QUICKTRANS_LATU
    uintptr_t off = (uintptr_t)out - (uintptr_t)tb->tc.ptr;

    tb->lazypc[succ_id] = exit_target - tb->pc;
    tb->jmp_target_arg[succ_id] = off;
    tb->jmp_reset_offset[succ_id] = off + B_STUB_SIZE;
    /* TU-internal branches use tu_jmp and never reach this link slot. */
    tb->canlink[succ_id] = 1;
#else
    (void)out;
    tb->next_pc[succ_id] = exit_target;
    tb->jmp_reset_offset[succ_id] = TB_JMP_OFFSET_INVALID;
    tb->jmp_insn_offset[succ_id] = TB_JMP_OFFSET_INVALID;
    tb->jmp_target_addr[succ_id] = 0;
#endif
}

static void ft_emit_direct_link_reset_slot(uint32_t **out)
{
#ifdef QUICKTRANS_LATU
#if B_STUB_SIZE == 8
    FT_LA_B_EMIT(out, 2);
    FT_LA_NOP_EMIT(out);
#elif B_STUB_SIZE == 4
    FT_LA_B_EMIT(out, 1);
#elif B_STUB_SIZE != 0
#error Unsupported B_STUB_SIZE for fast direct-link slot
#endif
#else
    (void)out;
#endif
}

static int ft_emit_direct_link_exit(TranslationBlock *tb, uint32_t **out,
                                    int succ_id, target_ulong target,
                                    int scratch_reg)
{
    uint32_t *start = *out;
    target_ulong exit_target = ft_exit_target_pc(target);

#ifdef QUICKTRANS_LATU
    ft_prepare_direct_link_exit(tb, *out, succ_id, exit_target);
    ft_emit_direct_link_reset_slot(out);
    ft_emit_jump_epilogue(out,
                          succ_id ? context_switch_native_to_bt_ret_id_1 :
                                    context_switch_native_to_bt_ret_id_0,
                          scratch_reg);
#else
    ft_emit_lats_direct_link_exit(tb, out, succ_id, exit_target, scratch_reg, false);
#endif
    return *out - start;
}

static int ft_emit_tu_unlink_exit(TranslationBlock *tb, uint32_t **out,
                                  int succ_id, target_ulong target,
                                  int scratch_reg)
{
#ifdef QUICKTRANS_LATU
    uint32_t *start = *out;
    target_ulong exit_target = ft_exit_target_pc(target);
    ADDR epilogue = succ_id ? context_switch_native_to_bt_ret_id_1 :
                              context_switch_native_to_bt_ret_id_0;

    if (tb) {
        tb->lazypc[succ_id] = exit_target - tb->pc;
    }
    FT_LA_PCADDI_EMIT(out, la_a0, 0);
    ft_emit_far_jump_preserve_a0(out, epilogue, scratch_reg);
    return *out - start;
#else
    return ft_emit_direct_link_exit(tb, out, succ_id, target, scratch_reg);
#endif
}

static bool ft_tu_direct_jmp_enabled(void)
{
    static bool initialized;
    static bool enabled;

    if (!initialized) {
        enabled = getenv("LATX_FT_TU_DIRECT_JMP") != NULL ||
                  (ft_tu_mode_enabled() &&
                   getenv("LATX_FT_TU_DIRECT_JMP_DISABLE") == NULL);
        initialized = true;
    }
    return enabled;
}

static bool ft_tu_direct_jcc_enabled(void)
{
    static bool initialized;
    static bool enabled;

    if (!initialized) {
        enabled = getenv("LATX_FT_TU_DIRECT_JCC") != NULL ||
                  (ft_tu_mode_enabled() &&
                   getenv("LATX_FT_TU_DIRECT_JCC_DISABLE") == NULL);
        initialized = true;
    }
    return enabled;
}

static int ft_emit_tu_jcc_compare(TranslationBlock *tb,
                                  uint32_t *code,
                                  uint32_t **out,
                                  target_ulong pc,
                                  const FastTemplateFields *fields,
                                  int lhs, int rhs,
                                  bool taken_if_equal)
{
#if defined(CONFIG_LATX_TU)
    bool stats_enabled = ft_tu_direct_stats_enabled();
#ifdef QUICKTRANS_LATU
    int exit_emitted;

    if (stats_enabled) {
        ft_tu_direct_emit_stats.jcc_candidates++;
    }
    if (!ft_tu_direct_jcc_enabled() || !tb || !tb->s_data ||
        !tb->s_data->next_tb[TU_TB_INDEX_NEXT] ||
        !tb->s_data->next_tb[TU_TB_INDEX_TARGET] ||
        FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_NEXT] == TB_JMP_RESET_OFFSET_INVALID ||
        FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] == TB_JMP_RESET_OFFSET_INVALID) {
        if (stats_enabled) {
            ft_tu_direct_emit_stats.jcc_ineligible++;
        }
        return 0;
    }
    if (taken_if_equal) {
        FT_LA_BEQ_EMIT(out, lhs, rhs, 0);
    } else {
        FT_LA_BNE_EMIT(out, lhs, rhs, 0);
    }
    FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] =
        (uintptr_t)(*out - 1) - (uintptr_t)tb->tc.ptr;
#ifndef QUICKTRANS_LATU_MINIMAL_HOST
    if (tu_bcc_jmp_retrying()) {
        FT_LA_NOP_EMIT(out);
    }
#endif
    FT_LA_B_EMIT(out, 0);
    FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_NEXT] =
        (uintptr_t)(*out - 1) - (uintptr_t)tb->tc.ptr;
    FT_LA_NOP_EMIT(out);
    tb->tu_unlink.stub_offset = (uintptr_t)*out - (uintptr_t)tb->tc.ptr;
    tb->tu_unlink.rel_num = 2;
    set_use_tu_jmp(tb);
    exit_emitted = ft_emit_tu_unlink_exit(tb, out, 0, pc + fields->size,
                                          la_t1);
    if (!exit_emitted) {
        if (stats_enabled) {
            ft_tu_direct_emit_stats.jcc_emit_fail++;
        }
        return 0;
    }
    exit_emitted = ft_emit_tu_unlink_exit(tb, out, 1, fields->imm64, la_t1);
    if (!exit_emitted) {
        if (stats_enabled) {
            ft_tu_direct_emit_stats.jcc_emit_fail++;
        }
        return 0;
    }
    if (stats_enabled) {
        ft_tu_direct_emit_stats.jcc_emitted++;
    }
    return *out - code;
#else
    bool has_next;
    bool has_target;

    if (stats_enabled) {
        ft_tu_direct_emit_stats.jcc_candidates++;
    }
    if (!ft_tu_direct_jcc_enabled() || !tb || !tb->s_data) {
        return 0;
    }
    has_next = tb->s_data->next_tb[TU_TB_INDEX_NEXT] != NULL &&
               FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_NEXT] != TB_JMP_RESET_OFFSET_INVALID;
    has_target = tb->s_data->next_tb[TU_TB_INDEX_TARGET] != NULL &&
                 FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] != TB_JMP_RESET_OFFSET_INVALID;
#ifdef CONFIG_SOFTMMU
    if (has_target && option_int_opt == 2 && fields->imm64 <= tb->pc) {
        has_target = false;
    }
#endif
    if (!has_next || !has_target) {
        if (stats_enabled) {
            ft_tu_direct_emit_stats.jcc_ineligible++;
        }
        return 0;
    }

    if (taken_if_equal) {
        FT_LA_BEQ_EMIT(out, lhs, rhs, 0);
    } else {
        FT_LA_BNE_EMIT(out, lhs, rhs, 0);
    }
    FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] =
        (uintptr_t)(*out - 1) - (uintptr_t)tb->tc.ptr;
    FT_LA_B_EMIT(out, 0);
    FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_NEXT] =
        (uintptr_t)(*out - 1) - (uintptr_t)tb->tc.ptr;
    if (stats_enabled) {
        ft_tu_direct_emit_stats.jcc_emitted++;
    }
    return *out - code;
#endif
#else
    (void)tb;
    (void)code;
    (void)out;
    (void)pc;
    (void)fields;
    (void)lhs;
    (void)rhs;
    (void)taken_if_equal;
    return 0;
#endif
}

static int ft_emit_tu_jcc_partial_compare(TranslationBlock *tb,
                                          uint32_t *code,
                                          uint32_t **out,
                                          target_ulong pc,
                                          const FastTemplateFields *fields,
                                          int lhs, int rhs,
                                          bool taken_if_equal)
{
#if defined(CONFIG_LATX_TU)
#ifdef QUICKTRANS_LATU
    if (tb) {
        FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_NEXT] = TB_JMP_RESET_OFFSET_INVALID;
        FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] = TB_JMP_RESET_OFFSET_INVALID;
    }
    return 0;
#else
    bool has_next;
    bool has_target;
    uint32_t *dispatch_branch;
    uint32_t *dispatch;

    if (!ft_tu_direct_jcc_enabled() || !tb || !tb->s_data) {
        if (tb) {
            FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_NEXT] = TB_JMP_RESET_OFFSET_INVALID;
            FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] = TB_JMP_RESET_OFFSET_INVALID;
        }
        return 0;
    }
    has_next = tb->s_data->next_tb[TU_TB_INDEX_NEXT] != NULL &&
               FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_NEXT] != TB_JMP_RESET_OFFSET_INVALID;
    has_target = tb->s_data->next_tb[TU_TB_INDEX_TARGET] != NULL &&
                 FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] != TB_JMP_RESET_OFFSET_INVALID;
#ifdef CONFIG_SOFTMMU
    if (has_target && option_int_opt == 2 && fields->imm64 <= tb->pc) {
        has_target = false;
    }
#endif
    if (has_next == has_target) {
        if (!has_next) {
            FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_NEXT] = TB_JMP_RESET_OFFSET_INVALID;
            FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] = TB_JMP_RESET_OFFSET_INVALID;
        }
        return 0;
    }

    if (has_next) {
        FastBranchKind taken_kind = taken_if_equal ? FT_BRANCH_BEQ :
                                                    FT_BRANCH_BNE;

        FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] = TB_JMP_RESET_OFFSET_INVALID;
        dispatch_branch = *out;
        if (taken_if_equal) {
            FT_LA_BEQ_EMIT(out, lhs, rhs, 0);
        } else {
            FT_LA_BNE_EMIT(out, lhs, rhs, 0);
        }
        FT_LA_B_EMIT(out, 0);
        FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_NEXT] =
            (uintptr_t)(*out - 1) - (uintptr_t)tb->tc.ptr;
        dispatch = *out;
        ft_patch_branch_to(dispatch_branch, taken_kind, lhs, rhs,
                           dispatch);
        ft_emit_direct_link_exit(tb, out, 1, fields->imm64, la_t1);
    } else {
        FastBranchKind not_taken_kind = taken_if_equal ? FT_BRANCH_BNE :
                                                        FT_BRANCH_BEQ;

        FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_NEXT] = TB_JMP_RESET_OFFSET_INVALID;
        dispatch_branch = *out;
        if (taken_if_equal) {
            FT_LA_BNE_EMIT(out, lhs, rhs, 0);
        } else {
            FT_LA_BEQ_EMIT(out, lhs, rhs, 0);
        }
        FT_LA_B_EMIT(out, 0);
        FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] =
            (uintptr_t)(*out - 1) - (uintptr_t)tb->tc.ptr;
        dispatch = *out;
        ft_patch_branch_to(dispatch_branch, not_taken_kind, lhs, rhs,
                           dispatch);
        ft_emit_direct_link_exit(tb, out, 0, pc + fields->size, la_t1);
    }
    return *out - code;
#endif
#else
    (void)tb;
    (void)code;
    (void)out;
    (void)pc;
    (void)fields;
    (void)lhs;
    (void)rhs;
    (void)taken_if_equal;
    return 0;
#endif
}

static int ft_emit_tu_jmp_branch_or_zero(TranslationBlock *tb,
                                         uint32_t *code,
                                         uint32_t **out,
                                         target_ulong target)
{
#if defined(CONFIG_LATX_TU)
    bool stats_enabled = ft_tu_direct_stats_enabled();
#ifdef QUICKTRANS_LATU
    int exit_emitted;

    if (stats_enabled) {
        ft_tu_direct_emit_stats.jmp_candidates++;
    }
    if (!ft_tu_direct_jmp_enabled() || !tb || !tb->s_data ||
        !tb->s_data->next_tb[TU_TB_INDEX_TARGET] ||
        FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] == TB_JMP_RESET_OFFSET_INVALID) {
        if (stats_enabled) {
            ft_tu_direct_emit_stats.jmp_ineligible++;
        }
        return 0;
    }
    FT_LA_B_EMIT(out, 0);
    FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] =
        (uintptr_t)(*out - 1) - (uintptr_t)tb->tc.ptr;
    FT_LA_NOP_EMIT(out);
    tb->tu_unlink.stub_offset = (uintptr_t)*out - (uintptr_t)tb->tc.ptr;
    tb->tu_unlink.rel_num = 1;
    set_use_tu_jmp(tb);
    exit_emitted = ft_emit_tu_unlink_exit(tb, out, 0, target, la_t1);
    if (!exit_emitted) {
        if (stats_enabled) {
            ft_tu_direct_emit_stats.jmp_emit_fail++;
        }
        return 0;
    }
    if (stats_enabled) {
        ft_tu_direct_emit_stats.jmp_emitted++;
    }
    return *out - code;
#else

    if (stats_enabled) {
        ft_tu_direct_emit_stats.jmp_candidates++;
    }
    if (!ft_tu_direct_jmp_enabled() || !tb || !tb->s_data ||
        !tb->s_data->next_tb[TU_TB_INDEX_TARGET] ||
        FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] == TB_JMP_RESET_OFFSET_INVALID) {
        if (tb) {
            FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] = TB_JMP_RESET_OFFSET_INVALID;
        }
        if (stats_enabled) {
            ft_tu_direct_emit_stats.jmp_ineligible++;
        }
        return 0;
    }
#ifdef CONFIG_SOFTMMU
    if (option_int_opt == 2 && target <= tb->pc) {
        FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] = TB_JMP_RESET_OFFSET_INVALID;
        if (stats_enabled) {
            ft_tu_direct_emit_stats.jmp_ineligible++;
        }
        return 0;
    }
#endif
    FT_LA_B_EMIT(out, 0);
    FT_TU_DATA(tb)->tu_jmp[TU_TB_INDEX_TARGET] =
        (uintptr_t)(*out - 1) - (uintptr_t)tb->tc.ptr;
    if (stats_enabled) {
        ft_tu_direct_emit_stats.jmp_emitted++;
    }
    return *out - code;
#endif
#else
    (void)tb;
    (void)code;
    (void)out;
    (void)target;
    return 0;
#endif
}
