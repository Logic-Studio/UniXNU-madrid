// Use the same EL1 MMU, GICv3, IRQ vectors and PSCI conduit as the SMP
// fixture. The linker's section GC drops the original ring test.
#define smp_main ring_main
#include "smp_guest.c"
#undef smp_main

static unsigned turn;

static int secondary(void)
{
    unsigned n = LOAD(turn);
    CHECK(n == 1 || n == 2);
    // PSTATE.I stays set across WFI. Pending PPI 27 wakes the core, then
    // irq() unmasks and requires a real acknowledgement by the EL1 vector.
    uint64_t deadline = now() + HZ / 200;
    __asm__ volatile ("msr cntv_cval_el0, %0\nmsr cntv_ctl_el0, %1\nisb"
                      : : "r"(deadline), "r"(UINT64_C(1)) : "memory");
    CHECK((READ(daif) & 0x80) && !(READ(cntv_ctl_el0) & 4) && now() < deadline);
    do {
        __asm__ volatile ("dsb sy\nwfi\nisb" ::: "memory");
    } while (!(READ(cntv_ctl_el0) & 4));
    CHECK(now() >= deadline && READ(icc_hppir1_el1) == TIMER && irq(1, TIMER));
    ++core[1].timer;
    STORE(core[1].ready, n);
    CHECK(irq(1, SGI) && LOAD(core[1].token) == n);
    ++core[1].sgi;
    send(0, n + 10);
    if (n == 2) return 0; // Leave the reactivated vCPU online.

    // Put CPU1's redistributor to sleep before requesting CPU_OFF.
    __asm__ volatile ("msr icc_igrpen1_el1, xzr\nisb" ::: "memory");
    REG(REDIST + STRIDE + 0x14) |= 2;
    uint64_t end = now() + HZ/10;
    while (!(REG(REDIST + STRIDE + 0x14) & 4)) CHECK(now() < end);
    smp_psci(0x84000002, 0, 0, 0);
    return __LINE__; // Successful CPU_OFF does not return.
}

static int primary(void)
{
    CHECK(cpus == 2);
    for (unsigned n = 1; n <= 2; ++n) {
        CHECK(smp_psci(0xc4000004, 1, 0, 0) == 1);
        STORE(turn, n);
        CHECK(!smp_psci(0xc4000003, 1, (uintptr_t)smp_secondary, 1));
        uint64_t end = now() + HZ;
        while (LOAD(core[1].ready) != n) CHECK(!LOAD(core[1].error) && now() < end);
        CHECK(!smp_psci(0xc4000004, 1, 0, 0));
        send(1, n);
        CHECK(irq(0, SGI) && LOAD(core[0].token) == n + 10);
        CHECK(core[1].timer == n*2 && core[1].sgi == n);
        put("CPU1 ON ppi27="); number(core[1].timer); put(" sgi0="); number(core[1].sgi); put("\n");
        if (n == 1) {
            while (smp_psci(0xc4000004, 1, 0, 0) != 1) CHECK(!LOAD(core[1].error) && now() < end);
            put("CPU1 OFF\n");
        }
    }
    CHECK(!smp_psci(0xc4000004, 1, 0, 0));
    return 0;
}

void smp_main(unsigned id)
{
    int rc = enable_mmu(id);
    if (!rc) rc = setup(id);
    if (!rc) rc = id ? secondary() : primary();
    if (id) {
        STORE(core[1].error, rc);
        return;
    }
    if (rc) {
        put("FAIL cpu0="); number(rc); put(" cpu1="); number(LOAD(core[1].error)); put("\n");
    } else put("Madrid PSCI PASS\n");
    smp_psci(0x84000008, 0, 0, 0);
}
