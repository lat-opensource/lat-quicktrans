/* SPDX-License-Identifier: MIT
 * Linux x86-64 guest. Run in LATU hard-FPU mode with tag tracking off.
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

static unsigned char *guard;
static volatile sig_atomic_t faults;
extern unsigned char fnsave_site[];

static void allow_save(int signal, siginfo_t *info, void *frame)
{
    ucontext_t *uc = frame;

    if (signal != SIGSEGV || info->si_addr != guard ||
        (uintptr_t)uc->uc_mcontext.gregs[REG_RIP] != (uintptr_t)fnsave_site ||
        ++faults != 1 || mprotect(guard, 65536, PROT_READ | PROT_WRITE)) {
        _exit(2);
    }
}

int main(void)
{
    const size_t span = 65536;
    unsigned char *pages = mmap(NULL, 3 * span, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct sigaction action = { .sa_sigaction = allow_save,
                                .sa_flags = SA_SIGINFO };
    unsigned short status;
    static const unsigned char one[10] = { [7] = 0x80, 0xff, 0x3f };

    if (pages == MAP_FAILED) {
        return 1;
    }
    guard = (unsigned char *)(((uintptr_t)pages + 2 * span - 1) &
                              ~(uintptr_t)(span - 1));
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSEGV, &action, NULL) ||
        mprotect(guard, span, PROT_NONE)) {
        return 1;
    }
    /* The header fits. The first x87 register store faults and is retried. */
    unsigned char *dest = guard - 28;
    asm volatile("fninit; fld1; .globl fnsave_site; fnsave_site: "
                 "fnsave (%1); fnstsw %0"
                 : "=m"(status) : "r"(dest) : "memory", "st");
    return faults != 1 || status != 0 || memcmp(dest + 28, one, sizeof(one));
}
