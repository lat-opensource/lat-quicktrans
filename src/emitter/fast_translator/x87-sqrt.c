/* SPDX-License-Identifier: MIT */
#if defined(QUICKTRANS_LATU) && !defined(CONFIG_SOFTMMU)
#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/helper-proto.h"
#include "latx-options.h"
#include "x87-sqrt.h"

/* A positive normal power of four has an exact normal square root in
 * every x87 precision and rounding mode. Preserve all condition bits. */
void ft_x87_sqrt_nonempty(CPUX86State *env)
{
    if (option_softfpu) {
        floatx80 *value = &env->fpregs[env->fpstt].d;
        unsigned exponent = value->high;
        if (value->low == (UINT64_C(1) << 63) && (exponent & 1) &&
            exponent < 0x7fff && !(env->fpus & ~env->fpuc & 0x3f)) {
            value->high = (exponent + 0x3fff) >> 1;
            return;
        }
    }
    helper_fsqrt(env);
}

#endif
