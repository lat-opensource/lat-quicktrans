/*
 * SPDX-FileCopyrightText: 2026 LATX Project Authors
 * SPDX-License-Identifier: MIT
 */

#if defined(CONFIG_SOFTMMU) && !defined(QUICKTRANS_LATU)
/* Address in t4, atomic argument in t2, original source or bit index in t1.
 * Return the previous memory value in t3; flags are committed by the caller. */
enum FtLockUpdate { FT_LOCK_ADD, FT_LOCK_AND, FT_LOCK_OR, FT_LOCK_XOR };

#define FT_FETCH_HELPERS(op) { (void *)helper_atomic_fetch_##op##b, \
    (void *)helper_atomic_fetch_##op##w_le, (void *)helper_atomic_fetch_##op##l_le, \
    (void *)helper_atomic_fetch_##op##q_le }
static void *const ft_fetch_helpers[][4] = {
    [FT_LOCK_ADD] = FT_FETCH_HELPERS(add),
    [FT_LOCK_AND] = FT_FETCH_HELPERS(and),
    [FT_LOCK_OR] = FT_FETCH_HELPERS(or),
    [FT_LOCK_XOR] = FT_FETCH_HELPERS(xor),
};
#undef FT_FETCH_HELPERS

#define FT_NEG_HELPER(name, ld, cas) \
static uint64_t name(CPUX86State *env, target_ulong addr, uint64_t unused, \
                     MemOpIdx oi) \
{ \
    uintptr_t ra = GETPC(); \
    uint64_t old = ld(env, addr, get_mmuidx(oi), ra); \
    for (;;) { \
        uint64_t observed = cas(env, addr, old, -old, oi, ra); \
        if (observed == old) { \
            return old; \
        } \
        old = observed; \
    } \
}
FT_NEG_HELPER(ft_neg8, cpu_ldub_mmuidx_ra, cpu_atomic_cmpxchgb_mmu)
FT_NEG_HELPER(ft_neg16, cpu_lduw_le_mmuidx_ra, cpu_atomic_cmpxchgw_le_mmu)
FT_NEG_HELPER(ft_neg32, cpu_ldl_le_mmuidx_ra, cpu_atomic_cmpxchgl_le_mmu)
FT_NEG_HELPER(ft_neg64, cpu_ldq_le_mmuidx_ra, cpu_atomic_cmpxchgq_le_mmu)
#undef FT_NEG_HELPER

static void ft_emit_lock_helper(uint32_t **out, void *func, int size)
{
    int offset = offsetof(CPUX86State, tmparea);
    ft_emit_li64(out, la_a1, offset);
    FT_LA_ADD_D_EMIT(out, la_a1, la_s0, la_a1);
    FT_LA_ST_D_EMIT(out, la_t4, la_a1, 0);
    FT_LA_ST_D_EMIT(out, la_t2, la_a1, 8);
    FT_LA_ST_D_EMIT(out, la_t1, la_a1, 16);
    bool context = ft_emit_nofp_helper_prologue(out);
    ft_emit_load_env(out, la_a1, offset, FT_LA_OPCODE_LD_D);
    ft_emit_load_env(out, la_a2, offset + 8, FT_LA_OPCODE_LD_D);
    ft_emit_cpu_env_ptr(out, la_a0);
    ft_emit_li32(out, la_a3, make_memop_idx(size, lsenv->tr_data->sys.mem_index));
    ft_emit_default_helper_call(out, func, 1u, context);
    ft_emit_store_env(out, la_a0, offset, FT_LA_OPCODE_ST_D);
    ft_emit_nofp_helper_epilogue(out, context);
    ft_emit_load_env(out, la_t3, offset, FT_LA_OPCODE_LD_D);
    ft_emit_load_env(out, la_t1, offset + 16, FT_LA_OPCODE_LD_D);
}

#ifdef CONFIG_ATOMIC
/* On a software TLB hit, a0 holds the host address. Require both access
 * tags to match so watchpoints, dirty tracking and MMIO use the helper. */
static void ft_emit_lock_tlb(uint32_t **out, FastBranchLabel *slow,
                             FastBranchFixup miss[2])
{
    int off = offsetof(X86CPU, neg.tlb.f) - offsetof(X86CPU, env) +
              lsenv->tr_data->sys.mem_index * sizeof(CPUTLBDescFast);
    ft_emit_load_env(out, la_a0, off + offsetof(CPUTLBDescFast, mask), FT_LA_OPCODE_LD_D);
    FT_LA_SRLI_D_EMIT(out, la_t0, la_t4, TARGET_PAGE_BITS - CPU_TLB_ENTRY_BITS);
    FT_LA_AND_EMIT(out, la_t0, la_t0, la_a0);
    ft_emit_load_env(out, la_a0, off + offsetof(CPUTLBDescFast, table), FT_LA_OPCODE_LD_D);
    if (hamt_enabled() && hamt_mode_dmw()) {
        FT_LA_LU52I_D_EMIT(out, la_a0, la_a0, 0x900);
    }
    FT_LA_ADD_D_EMIT(out, la_a0, la_a0, la_t0);
    FT_LA_OR_EMIT(out, la_t3, la_t4, la_zero);
    FT_LA_BSTRINS_D_EMIT(out, la_t3, la_zero, TARGET_PAGE_BITS - 1, 0);
    FT_LA_LD_D_EMIT(out, la_t0, la_a0, offsetof(CPUTLBEntry, addr_read));
    ft_emit_branch_placeholder(out, &miss[0], FT_BRANCH_BNE, la_t0, la_t3, slow);
    FT_LA_LD_D_EMIT(out, la_t0, la_a0, offsetof(CPUTLBEntry, addr_write));
    ft_emit_branch_placeholder(out, &miss[1], FT_BRANCH_BNE, la_t0, la_t3, slow);
    FT_LA_LD_D_EMIT(out, la_a0, la_a0, offsetof(CPUTLBEntry, addend));
    if (hamt_enabled() && hamt_mode_dmw()) {
        FT_LA_LU52I_D_EMIT(out, la_a0, la_a0, 0x900);
    }
    FT_LA_ADD_D_EMIT(out, la_a0, la_a0, la_t4);
}

#endif

static void ft_emit_lock_update(uint32_t **out, const FastTemplateFields *f,
                                int width, enum FtLockUpdate update)
{
    static void *const neg[] = { ft_neg8, ft_neg16, ft_neg32, ft_neg64 };
    int size = __builtin_ctz(width) - 3;
    void *helper = ft_fetch_helpers[update][size];
    if (f->id == dt_X86_INS_NEG || f->id == dt_X86_INS_ADC ||
        f->id == dt_X86_INS_SBB) {
        ft_emit_lock_helper(out, f->id == dt_X86_INS_NEG ? neg[size] : helper, size);
        return;
    }
#ifndef CONFIG_ATOMIC
    ft_emit_lock_helper(out, helper, size);
#else
    static const uint32_t wide[][2] = {
        [FT_LOCK_ADD] = { FT_LA_OPCODE_AMADD_DB_W, FT_LA_OPCODE_AMADD_DB_D },
        [FT_LOCK_AND] = { FT_LA_OPCODE_AMAND_DB_W, FT_LA_OPCODE_AMAND_DB_D },
        [FT_LOCK_OR] = { FT_LA_OPCODE_AMOR_DB_W, FT_LA_OPCODE_AMOR_DB_D },
        [FT_LOCK_XOR] = { FT_LA_OPCODE_AMXOR_DB_W, FT_LA_OPCODE_AMXOR_DB_D },
    };
    bool bit = f->id == dt_X86_INS_BTC || f->id == dt_X86_INS_BTR || f->id == dt_X86_INS_BTS;
    bool cas = width < 32 && update != FT_LOCK_ADD;
    bool hamt = can_do_hamt(lsenv->cpu_state);
    bool fast = hamt && option_fast_atomic;
    if ((bit && width == 16) ||
        (width < 32 && !(cpuinfo & (cas ? CPUINFO_LAMCAS : CPUINFO_LAM_BH))) ||
        (!hamt && option_smmu_slow)) {
        ft_emit_lock_helper(out, helper, size);
        return;
    }

    FastBranchLabel slow = {0}, done = {0};
    FastBranchFixup miss[4], success;
    unsigned n = 0;
    int addr = hamt ? la_t4 : la_a0;
    /* Fast HAMT handles alignment at the host access. */
    if (!fast && width > 8) {
        FT_LA_ANDI_EMIT(out, la_t0, la_t4, width / 8 - 1);
        ft_emit_branch_placeholder(out, &miss[n++], FT_BRANCH_BNE, la_t0, la_zero, &slow);
    }
    if (!hamt) {
        ft_emit_lock_tlb(out, &slow, &miss[n]);
        n += 2;
    }
    if (cas) {
        uint32_t *retry = *out;
        uint32_t op = update == FT_LOCK_AND ? FT_LA_OPCODE_AND :
                      update == FT_LOCK_OR ? FT_LA_OPCODE_OR : FT_LA_OPCODE_XOR;
        ft_emit_raw(out, ft_gpr3_imm12(width == 8 ? FT_LA_OPCODE_LD_B : FT_LA_OPCODE_LD_H,
                                       la_t3, addr, 0));
        FT_LA_OR_EMIT(out, la_a1, la_t3, la_zero);
        ft_emit_raw(out, ft_gpr3(op, la_t0, la_t3, la_t2));
        ft_emit_raw(out, ft_gpr3(width == 8 ? FT_LA_OPCODE_AMCAS_DB_B : FT_LA_OPCODE_AMCAS_DB_H,
                                 la_t3, addr, la_t0));
        if (hamt && !fast) {
            FT_LA_B_EMIT(out, 2);
            ft_emit_branch_placeholder(out, &miss[n++], FT_BRANCH_B, 0, 0, &slow);
        }
        FT_LA_BNE_EMIT(out, la_t3, la_a1, retry - *out);
    } else {
        uint32_t opcode = width < 32 ?
            (width == 8 ? FT_LA_OPCODE_AMADD_DB_B : FT_LA_OPCODE_AMADD_DB_H) :
            wide[update][width == 64];
        ft_emit_raw(out, ft_gpr3(opcode, la_t3, addr, la_t2));
        if (hamt && !fast) {
            FT_LA_B_EMIT(out, 2);
            ft_emit_branch_placeholder(out, &miss[n++], FT_BRANCH_B, 0, 0, &slow);
        }
    }
    if (n) {
        ft_emit_branch_placeholder(out, &success, FT_BRANCH_B, 0, 0, &done);
        ft_bind_branch_label(&slow, *out);
        for (unsigned i = 0; i < n; ++i) {
            ft_resolve_branch_fixup(&miss[i]);
        }
        ft_emit_lock_helper(out, helper, size);
        ft_bind_branch_label(&done, *out);
        ft_resolve_branch_fixup(&success);
    }
#endif /* CONFIG_ATOMIC */
}
#endif
