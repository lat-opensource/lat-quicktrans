/*
 * SPDX-FileCopyrightText: 2026 LATX Project Authors
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef QUICKTRANS_I386_ADDRESS_H
#define QUICKTRANS_I386_ADDRESS_H

/* 16-bit ModR/M addressing uses BX, BP, SI and DI and has no SIB byte. */
static inline void ft_i386_address_regs(int mod, int rm, int *base, int *index)
{
    static const signed char bases[] = { 3, 3, 5, 5, 6, 7, 5, 3 };
    static const signed char indexes[] = { 6, 7, 6, 7, -1, -1, -1, -1 };

    *base = mod == 0 && rm == 6 ? -1 : bases[rm];
    *index = indexes[rm];
}
#endif
