/* Isolated QEMU virt guest only. No XNU hooks or phone MMIO. */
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

/* The virtual machine is started with no EL2 or secure world. Only CPU0
 * maps the three GICv3 pages, after its own 16 KiB page table is active. */
#define MMIO32(address) (*(volatile uint32_t *)(uintptr_t)(address))
#define GICD_CTLR MMIO32(0x08000000)
#define GICR_AFFINITY MMIO32(0x080a000c)
#define GICR_WAKER MMIO32(0x080a0014)
#define GICR_GROUP MMIO32(0x080b0080)
#define GICR_ENABLE MMIO32(0x080b0100)
#define GICR_DISABLE MMIO32(0x080b0180)
#define GICR_PENDING MMIO32(0x080b0200)
#define GICR_ACTIVE MMIO32(0x080b0300)
#define PPI_PRIORITY (*(volatile uint8_t *)(uintptr_t)(0x080b0400 + 27))
#define PPI_BIT (1u << 27)

extern const char madrid_timer_vectors[];
volatile struct {
    uint64_t intid, ctl, tick, count;
} madrid_irq_sample;

static uint64_t ticks(void)
{
    uint64_t now;
    __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(now) : : "memory");
    return now;
}

static int redistributor_sleep(unsigned asleep)
{
    uint64_t limit = ticks() + 625000;
    GICR_WAKER = (GICR_WAKER & ~2u) | (asleep << 1);
    __asm__ volatile("dsb sy" ::: "memory");
    do {
        // ProcessorSleep and ChildrenAsleep must both reach the requested state.
        if ((GICR_WAKER & 6) == asleep * 6) return 1;
    } while (ticks() < limit);
    return 0;
}

static int deliver(unsigned n)
{
    // While PSTATE.I is set, the timer may assert its PPI but the vector
    // must not run. The counter provides a bound even if no IRQ arrives.
    if ((GICR_PENDING | GICR_ACTIVE) & PPI_BIT) return 4;
    uint64_t deadline = ticks() + 62500;
    __asm__ volatile("msr cntv_cval_el0, %0\nmsr cntv_ctl_el0, %1\nisb"
                     : : "r"(deadline), "r"(UINT64_C(1)) : "memory");
    if (ticks() >= deadline || (GICR_PENDING & PPI_BIT)) return 5;
    while (ticks() < deadline + 625000 && !(GICR_PENDING & PPI_BIT)) {}
    uint64_t next;
    __asm__ volatile("mrs %0, icc_hppir1_el1" : "=r"(next) : : "memory");
    if (next != 27 || !(GICR_PENDING & PPI_BIT) || (GICR_ACTIVE & PPI_BIT) ||
        madrid_irq_sample.count != n-1) return 6;

    __asm__ volatile("msr daifclr, #2\nisb" : : : "memory");
    while (madrid_irq_sample.count < n && ticks() < deadline + 1250000) {}
    __asm__ volatile("msr daifset, #2\nisb" : : : "memory");
    if (madrid_irq_sample.count != n || madrid_irq_sample.intid != 27) return 7;
    if ((madrid_irq_sample.ctl & 7) != 5 || madrid_irq_sample.tick < deadline ||
        madrid_irq_sample.tick > deadline + 1250000) return 8;
    if ((GICR_ACTIVE | GICR_PENDING) & PPI_BIT) return 9;
    return 0;
}

int madrid_timer_irq(void)
{
    uint64_t vbar, pmr, group, cval, ctl, sre, masks;
    if (!cpu(0) || (uintptr_t)madrid_timer_vectors % 2048 || madrid_irq_sample.count) return 1;
    __asm__ volatile("mrs %0, daif\nmrs %1, icc_sre_el1" : "=r"(masks), "=r"(sre));
    uint32_t dist = GICD_CTLR;
    // Single security state with affinity routing, redistributor for MPIDR 0.
    if (!(masks & 0x80) || !(sre & 1)) return 2;
    if ((dist & 0x50) != 0x50 || GICR_AFFINITY) return 10;
    __asm__ volatile("mrs %0, vbar_el1\nmrs %1, icc_pmr_el1\nmrs %2, icc_igrpen1_el1\n"
                     "mrs %3, cntv_cval_el0\nmrs %4, cntv_ctl_el0"
                     : "=r"(vbar), "=r"(pmr), "=r"(group), "=r"(cval), "=r"(ctl));
    if (ctl & 1) return 3;
    unsigned asleep = (GICR_WAKER >> 1) & 1;
    if (!redistributor_sleep(0)) return 11;
    if ((GICR_ACTIVE | GICR_PENDING) & PPI_BIT) return 12;

    uint32_t enabled = GICR_ENABLE & PPI_BIT, groups = GICR_GROUP;
    uint8_t priority = PPI_PRIORITY;
    GICR_DISABLE = PPI_BIT;
    __asm__ volatile("dsb sy" ::: "memory");
    GICR_GROUP = groups | PPI_BIT;
    PPI_PRIORITY = 0x40;
    GICR_ENABLE = PPI_BIT;
    GICD_CTLR = dist | 2;
    __asm__ volatile("dsb sy\nmsr vbar_el1, %0\nmsr icc_pmr_el1, %1\n"
                     "msr icc_igrpen1_el1, %2\nisb"
                     : : "r"(madrid_timer_vectors), "r"(UINT64_C(0x80)), "r"(UINT64_C(1)) : "memory");
    int result = deliver(1);
    if (!result) result = deliver(2);
    __asm__ volatile("msr cntv_ctl_el0, xzr\nisb\nmsr cntv_cval_el0, %0\n"
                     "msr cntv_ctl_el0, %1\nmsr icc_igrpen1_el1, %2\nmsr icc_pmr_el1, %3\n"
                     "msr vbar_el1, %4\nisb"
                     : : "r"(cval), "r"(ctl & 3), "r"(group), "r"(pmr), "r"(vbar) : "memory");
    GICR_DISABLE = PPI_BIT;
    __asm__ volatile("dsb sy" ::: "memory");
    PPI_PRIORITY = priority;
    GICR_GROUP = groups;
    GICR_ENABLE = enabled;
    GICD_CTLR = dist;
    __asm__ volatile("dsb sy\nisb" ::: "memory");
    if (asleep && !redistributor_sleep(1)) return 13;
    return result;
}
