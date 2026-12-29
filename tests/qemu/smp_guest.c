// QEMU virt EL1 diagnostic. No board addresses, XNU payload or disk.
#include <stdint.h>
#ifndef MADRID_QEMU
#error The PSCI conduit and MMIO in this file are specific to QEMU virt
#endif

enum {
    PAGE = 16384, MAX_CPUS = 8, HZ = 62500000, ROUNDS = 2,
    DIST = 0x08000000, REDIST = 0x080a0000, STRIDE = 0x20000, UART = 0x09000000,
    TIMER = 27, SGI = 0, MASK = (1u << TIMER) | (1u << SGI)
};
#define REG(p) (*(volatile uint32_t *)(uintptr_t)(p))
#define READ(r) ({ uint64_t v; __asm__ volatile ("mrs %0, " #r : "=r"(v)); v; })
#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)
#define LOAD(p) __atomic_load_n(&(p), __ATOMIC_ACQUIRE)
#define STORE(p, v) __atomic_store_n(&(p), (v), __ATOMIC_RELEASE)

extern char _start[], writable[], limit[], stack_base[][PAGE], smp_secondary[];
extern int64_t smp_psci(uint64_t fn, uint64_t affinity, uint64_t entry, uint64_t context);
static unsigned cpus;
static struct {
    unsigned ready, error, affinity, token, received, timer, sgi;
} core[MAX_CPUS];

// Shared 16 KiB translation tables. Map only the guest and the three
// kinds of MMIO that it uses. RAM is normal, inner-shareable, non-cacheable.
enum { ENTRIES = PAGE / sizeof(uint64_t) };
static _Alignas(PAGE) uint64_t root[ENTRIES], io[ENTRIES], ram[ENTRIES];

static int enable_mmu(unsigned id)
{
    const uint64_t xn = 3ull << 53, leaf = (1ull << 54) | (1 << 10) | 3;
    const uint64_t tcr = 32 | (3 << 12) | (2 << 14) | (32 << 16) | (1 << 23) | (1 << 30);
    uint64_t ctl = READ(sctlr_el1);
    CHECK(!(ctl & 0x1005));
    if (!id) {
        root[DIST >> 25] = (uintptr_t)io | 3;
        root[(uintptr_t)_start >> 25] = (uintptr_t)ram | 3;
        io[0] = DIST | leaf | xn;
        io[(UART - DIST) / PAGE] = UART | leaf | xn;
        for (unsigned i = 0; i < MAX_CPUS; ++i) {
            unsigned base = REDIST + i * STRIDE;
            io[(base - DIST) / PAGE] = base | leaf | xn;
            io[(base + 0x10000 - DIST) / PAGE] = (base + 0x10000) | leaf | xn;
        }
        for (uintptr_t p = (uintptr_t)_start; p < (uintptr_t)limit; p += PAGE)
            ram[(p >> 14) % ENTRIES] = p | leaf | (3 << 8) | 4 |
                                       (p < (uintptr_t)writable ? 1 << 7 : xn);
    }
    __asm__ volatile ("dsb sy\nmsr mair_el1, %0\nmsr tcr_el1, %1\nisb\n"
                      "msr ttbr0_el1, %2\nisb\ntlbi vmalle1\ndsb sy\nisb\n"
                      "msr sctlr_el1, %3\nisb"
                      : : "r"(UINT64_C(0x4400)), "r"(tcr), "r"((uintptr_t)root),
                          "r"(ctl | 1) : "memory");
    CHECK((READ(sctlr_el1) & 1) && READ(tcr_el1) == tcr);
    return 0;
}

static uint64_t now(void)
{
    __asm__ volatile ("isb" ::: "memory");
    return READ(cntvct_el0);
}

static int irq(unsigned id, unsigned expected)
{
    volatile uint32_t *latched = (volatile uint32_t *)stack_base[id];
    uint64_t timeout = now() + HZ;
    *latched = 0;
    __asm__ volatile ("msr daifclr, #2\nisb" ::: "memory");
    while (!*latched && now() < timeout) {}
    __asm__ volatile ("msr daifset, #2\nisb" ::: "memory");
    return *latched == expected + 1;
}

static int setup(unsigned id)
{
    CHECK(READ(CurrentEL) == 4 && READ(cntfrq_el0) == HZ);
    CHECK((READ(midr_el1) & 0xff00fff0u) == 0x4100d470u && (READ(icc_sre_el1) & 1));
    uint64_t affinity = READ(mpidr_el1) & UINT64_C(0xff00ffffff);
    CHECK(affinity == id);
    core[id].affinity = affinity;
    unsigned rd = REDIST + id * STRIDE, sgi = rd + 0x10000;
    CHECK(REG(rd + 12) == affinity && (REG(DIST) & 0x50) == 0x50);
    if (!id) {
        // The same ELF discovers the actual number of redistributors at boot.
        for (cpus = 1; cpus <= MAX_CPUS; ++cpus)
            if (REG(REDIST + (cpus-1) * STRIDE + 8) & 16) break;
        CHECK(cpus <= MAX_CPUS);
        REG(DIST) |= 2;
    }
    REG(rd + 0x14) &= ~2u;
    uint64_t end = now() + HZ / 10;
    while (REG(rd + 0x14) & 6) CHECK(now() < end);
    REG(sgi + 0x80) |= MASK;
    *(volatile uint8_t *)(uintptr_t)(sgi + 0x400 + SGI) = 0x40;
    *(volatile uint8_t *)(uintptr_t)(sgi + 0x400 + TIMER) = 0x40;
    REG(sgi + 0x100) = MASK;
    __asm__ volatile ("dsb sy\nmsr icc_pmr_el1, %0\nmsr icc_igrpen1_el1, %1\nisb"
                      : : "r"(UINT64_C(0x80)), "r"(UINT64_C(1)) : "memory");
    uint64_t deadline = now() + HZ / 1000;
    __asm__ volatile ("msr cntv_cval_el0, %0\nmsr cntv_ctl_el0, %1\nisb"
                      : : "r"(deadline), "r"(UINT64_C(1)) : "memory");
    CHECK(irq(id, TIMER) && now() >= deadline && !(READ(cntv_ctl_el0) & 1));
    core[id].timer++;
    return 0;
}

static void send(unsigned next, unsigned token)
{
    STORE(core[next].token, token);
    __asm__ volatile ("dsb ishst\nmsr icc_sgi1r_el1, %0\nisb"
                      : : "r"(UINT64_C(1) << next) : "memory");
}

static int exercise(unsigned id)
{
    int error = setup(id);
    if (error) return error;
    if (!id) {
        int64_t version = smp_psci(0x84000000, 0, 0, 0);
        CHECK(version >= 0x10000 && version < 0x80000000LL);
        for (unsigned c = 1; c < cpus; ++c) {
            CHECK(smp_psci(0xc4000004, c, 0, 0) == 1);
            CHECK(!smp_psci(0xc4000003, c, (uintptr_t)smp_secondary, c));
            uint64_t end = now() + HZ;
            while (!LOAD(core[c].ready)) CHECK(now() < end && !LOAD(core[c].error));
            CHECK(!smp_psci(0xc4000004, c, 0, 0));
        }
    }
    STORE(core[id].ready, 1);
    // A complete ring twice. A misrouted IRQ cannot carry the expected
    // token, and a stale SGI cannot satisfy the second trip.
    unsigned next = (id + 1) % cpus;
    for (unsigned r = 0; r < ROUNDS; ++r) {
        if (!id) send(next, r * cpus + 1);
        CHECK(irq(id, SGI));
        unsigned token = LOAD(core[id].token);
        CHECK(token == r * cpus + (id ? id : cpus));
        core[id].received = token;
        core[id].sgi++;
        if (id) send(next, token + 1);
    }
    return 0;
}

static void put(const char *text)
{
    while (*text) REG(UART) = *text++;
}

static void number(unsigned n)
{
    if (n >= 10) number(n / 10);
    REG(UART) = '0' + n % 10;
}

void smp_main(unsigned id)
{
    int rc = enable_mmu(id);
    if (!rc) rc = exercise(id);
    STORE(core[id].error, rc);
    if (id) return;
    put("MR-SMP EL1 cores="); number(cpus);
    put(" gicd_typer="); number(REG(DIST + 4)); put("\n");
    for (unsigned i = 0; i < cpus && i < MAX_CPUS; ++i) {
        put("CPU "); number(i);
        put(" affinity="); number(core[i].affinity);
        put(" ppi27="); number(core[i].timer);
        put(" sgi0="); number(core[i].sgi);
        put(" token="); number(core[i].received);
        put(" error="); number(LOAD(core[i].error));
        put("\n");
    }
    put(rc ? "MR-SMP FAIL\n" : "MR-SMP PASS\n");
    smp_psci(0x84000008, 0, 0, 0);
}
