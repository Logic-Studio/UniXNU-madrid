/* Isolated QEMU virt guest only. No XNU hooks, board requests or interrupt handler. */
#include <stdint.h>
#ifndef MADRID_QEMU
#error This fixture must only be linked into the synthetic QEMU guest
#endif

extern uint64_t madrid_psci(uint64_t call, uint64_t target, uint64_t entry, uint64_t context);
extern void madrid_second_entry(void);
static uint32_t response;
enum { COOKIE = 0x51454d55 };

static int cpu(unsigned id)
{
    uint64_t el, midr, affinity, freq, route;
    __asm__ volatile("mrs %0, CurrentEL\nmrs %1, midr_el1\nmrs %2, mpidr_el1\n"
                     "mrs %3, cntfrq_el0\nmrs %4, id_aa64pfr0_el1"
                     : "=r"(el), "=r"(midr), "=r"(affinity), "=r"(freq), "=r"(route));
    return el == 4 && (midr & 0xff00fff0u) == 0x4100d470u &&
           (affinity & UINT64_C(0xff00ffffff)) == id && freq == 62500000 &&
           ((route >> 24) & 15) >= 1;
}

/* Check an actual future deadline and observe the status transition with
 * interrupts masked. Restore the virtual timer before publishing a result. */
int madrid_timer_elapsed(void)
{
    uint64_t compare, control, begin, end = 0, status;
    __asm__ volatile("mrs %0, cntv_cval_el0\nmrs %1, cntv_ctl_el0\n"
                     "msr cntv_ctl_el0, xzr\nisb\nmrs %2, cntvct_el0"
                     : "=r"(compare), "=r"(control), "=r"(begin) : : "memory");
    uint64_t deadline = begin + 62500;
    __asm__ volatile("msr cntv_cval_el0, %1\nmsr cntv_ctl_el0, %2\nisb\nmrs %0, cntv_ctl_el0"
                     : "=r"(status) : "r"(deadline), "r"(UINT64_C(3)) : "memory");
    int ok = (status & 7) == 3;
    for (unsigned polls = 0; ok && polls < 2000000; ++polls) {
        __asm__ volatile("isb\nmrs %0, cntv_ctl_el0\nmrs %1, cntvct_el0"
                         : "=r"(status), "=r"(end) : : "memory");
        if (status & 4) break;
    }
    __asm__ volatile("msr cntv_ctl_el0, xzr\nisb\nmsr cntv_cval_el0, %0\n"
                     "msr cntv_ctl_el0, %1\nisb" : : "r"(compare), "r"(control & 3) : "memory");
    return ok && (status & 7) == 7 && end >= deadline;
}

void madrid_qemu_secondary(uint64_t context)
{
    unsigned ok = context == COOKIE && cpu(1) && madrid_timer_elapsed();
    __atomic_store_n(&response, ok ? COOKIE : 1, __ATOMIC_RELEASE);
}

int madrid_virtual_second(void)
{
    if (!cpu(0)) return 1;
    uint32_t version = madrid_psci(0x84000000, 0, 0, 0);
    if (version < 0x10000 || version >> 31) return 2;
    if (madrid_psci(0xc4000004, 1, 0, 0) != 1 || response) return 3;
    if (madrid_psci(0xc4000003, 1, (uintptr_t)madrid_second_entry, COOKIE)) return 4;
    for (unsigned spins = 0; spins < 20000000; ++spins) {
        uint32_t reply = __atomic_load_n(&response, __ATOMIC_ACQUIRE);
        if (reply)
            return reply == COOKIE && madrid_psci(0xc4000004, 1, 0, 0) == 0 ? 0 : 5;
    }
    return 6;
}
