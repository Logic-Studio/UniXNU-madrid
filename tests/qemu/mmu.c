// AArch64 EL1 translation test. Only linked into the isolated QEMU virt guest.
#include "Madrid.h"

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)
#define PAGE 16384u
#define TABLE_ENTRIES (PAGE / sizeof(uint64_t))
#define UART 0x09000000u
#define ALIAS 0x20000000u
#define GPU_IOVA 0x201000u
#define ATTR_NORMAL (UINT64_C(1) << 2)
#define READ_ONLY (UINT64_C(1) << 7)
#define INNER_SHAREABLE (UINT64_C(3) << 8)
#define ACCESSED (UINT64_C(1) << 10)
#define PXN (UINT64_C(1) << 53)
#define UXN (UINT64_C(1) << 54)
#define PA_MASK UINT64_C(0x0000fffffffff000)

// Linker boundaries are PC-relative symbols. A pointer to the exclusive
// end must not become a data relocation outside the guest allocation.
__attribute__((visibility("hidden"))) extern const char _start[], data_start[], memory_end[];
__attribute__((visibility("hidden"))) extern uint8_t texture_start[], texture_limit[];

// One L2, one L3 for guest and texture at offset 0x1004000, one for PL011,
// one for the read-only alias and up to two for an aligned ramfb.
enum { CPU_TABLES = 6 };
static _Alignas(PAGE) uint64_t cpu[CPU_TABLES][TABLE_ENTRIES];
static _Alignas(PAGE) uint64_t gpu[TABLE_ENTRIES];
static _Alignas(PAGE) volatile uint32_t data[PAGE/sizeof(uint32_t)];

static bool map(uintptr_t va, uintptr_t pa, uint64_t flags, size_t *used)
{
    if ((va | pa) % PAGE || va >= UINT64_C(1)<<32 || pa >= UINT64_C(1)<<32) return false;
    uint64_t *parent = &cpu[0][va >> 25];
    if (!*parent) {
        if (*used == CPU_TABLES) return false;
        *parent = (uintptr_t)cpu[(*used)++] | 3u;
    }
    uint64_t *leaf = (uint64_t *)(*parent & ~(uint64_t)(PAGE-1));
    size_t index = (va >> 14) & (TABLE_ENTRIES-1);
    if (leaf[index]) return false;
    leaf[index] = pa | flags | ACCESSED | UXN | 3u;
    return true;
}

static uint64_t translate(uintptr_t va, bool write)
{
    uint64_t par;
    if (write) {
        __asm__ volatile ("at s1e1w, %1\nisb\nmrs %0, par_el1" : "=r"(par) : "r"(va) : "memory");
    } else {
        __asm__ volatile ("at s1e1r, %1\nisb\nmrs %0, par_el1" : "=r"(par) : "r"(va) : "memory");
    }
    return par & 1 ? UINT64_MAX : (par & PA_MASK) | (va & 4095);
}

int madrid_test_leaf(uint64_t physical)
{
    return translate(physical, true) == physical && translate(physical+4095, false) == physical+4095;
}

static int compare_gpu_leaves(void)
{
    // Use the real board builder, not an emulated GPU. The inactive device
    // table points at the very same 16 KiB backing that EL1 translates.
    ArmSmmu4KConfig cfg = {39, 40, (uintptr_t)gpu, 4};
    ArmSmmu4KRange backing = {GPU_IOVA, (uintptr_t)data, PAGE, ArmSmmu4KRead, 0, 3};
    ArmSmmu4KResult result;
    CHECK(madrid_gpu_tables(0x44051401, &cfg, &backing, 1, gpu, 4, &result) == ArmSmmu4KSuccess);
    CHECK(result.leaf_pages == 4 && result.table_pages == 3 && result.start_level == 1);
    CHECK(result.root_physical == (uintptr_t)gpu);
    const volatile uint32_t *view = (const volatile uint32_t *)ALIAS;
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t iova = GPU_IOVA + i*4096;
        uint64_t *next = gpu;
        for (unsigned shift = 30; shift > 12; shift -= 9) {
            uint64_t pte = next[(iova >> shift) & 511];
            CHECK((pte & 3u) == 3 && (pte & PA_MASK) >= (uintptr_t)gpu + 4096);
            CHECK((pte & PA_MASK) <= (uintptr_t)gpu + 8192);
            next = (uint64_t *)(pte & PA_MASK);
        }
        uint64_t leaf = next[(iova >> 12) & 511];
        uint64_t perms = READ_ONLY | ACCESSED | PXN | UXN | 3;
        CHECK((leaf & perms) == perms);
        uintptr_t pa = (uintptr_t)data + i*4096;
        CHECK((leaf & PA_MASK) == pa && translate(ALIAS + i*4096, false) == pa);
        CHECK(translate(pa, true) == pa && translate(ALIAS + i*4096, true) == UINT64_MAX);
        data[i*1024] = 0x4d520000 + i;
        data[i*1024+1023] = 0x44530000 + i;
    }
    __asm__ volatile ("dsb sy" ::: "memory");
    for (unsigned i = 0; i < 4; ++i) {
        CHECK(view[i*1024] == 0x4d520000 + i && view[i*1024+1023] == 0x44530000 + i);
    }
    return 0;
}

// The GPA is the real GOP backing selected by ArmVirt, never an MMIO
// framebuffer on a phone. Map its whole, exclusively reserved CPU pages.
// Every active translation is checked against a separate, inactive GPU
// page table built by the production board function. The GPU has no writes.
static int compare_framebuffer(uint64_t fb, uint64_t bytes)
{
    enum { TABLES = 10 };
    _Alignas(4096) uint64_t pool[TABLES * 512];
    uint64_t base = (uintptr_t)pool;
    const uint64_t iova = UINT64_C(0x44000000);
    ArmSmmu4KConfig cfg = {39, 40, base, bytes/4096};
    ArmSmmu4KRange backing = {iova, fb, bytes, ArmSmmu4KRead, 0, 3};
    ArmSmmu4KResult result;
    CHECK(madrid_gpu_tables(0x44051401, &cfg, &backing, 1, pool, TABLES, &result) == ArmSmmu4KSuccess);
    CHECK(result.start_level == 1 && result.root_physical == base && result.leaf_pages == bytes/4096);
    CHECK(result.table_pages == 2 + (bytes+0x1fffff)/0x200000 && result.table_pages <= TABLES);
    CHECK(translate(fb - 1, false) == UINT64_MAX && translate(fb + bytes, false) == UINT64_MAX);
    for (uint64_t offset = 0; offset < bytes; offset += 4096) {
        uint64_t va = iova + offset;
        const uint64_t *table = pool;
        for (unsigned shift = 30; shift > 12; shift -= 9) {
            uint64_t desc = table[(va >> shift) & 511];
            uint64_t next = desc & PA_MASK;
            CHECK((desc & 3) == 3 && next >= base+4096 && next < base+4096*result.table_pages);
            table = (const uint64_t *)(uintptr_t)next;
        }
        uint64_t leaf = table[(va >> 12) & 511];
        uint64_t required = READ_ONLY | ACCESSED | PXN | UXN | INNER_SHAREABLE | 3;
        CHECK((leaf & required) == required && !(leaf & (7u << 2)));
        CHECK((leaf & PA_MASK) == fb+offset);
        CHECK(translate(fb+offset, true) == fb+offset && translate(fb+offset+4095, false) == fb+offset+4095);
        if (offset+4096 == bytes && ((va >> 12) & 511) != 511) CHECK(!table[((va >> 12) & 511)+1]);
    }
    return 0;
}

int madrid_test_translation(uint64_t start, uint64_t args, uint64_t fb, uint64_t bytes, int irq)
{
    const uint64_t rw = (uintptr_t)data_start, end = (uintptr_t)memory_end;
    const uint64_t surface = (uintptr_t)texture_start;
    const uint64_t texture_bytes = !fb ? 0 : (bytes == 774*PAGE ? 779u : 153u)*PAGE;
    CHECK(start >= 0x40000000 && end <= 0x80000000 && start + PAGE == (uintptr_t)_start);
    CHECK(start < rw && rw < end && end <= args && end-start < (1u << 20));
    CHECK(surface == end + PAGE && (uintptr_t)texture_limit == surface + 779u*PAGE);
    CHECK((uintptr_t)texture_limit + PAGE <= args && (uintptr_t)texture_limit - start < 15u*1024*1024);
    CHECK(!((start | rw | end) & (PAGE-1)));
    uint64_t ctl, mmfr, actual;
    __asm__ volatile ("mrs %0, sctlr_el1" : "=r"(ctl));
    __asm__ volatile ("mrs %0, id_aa64mmfr0_el1" : "=r"(mmfr));
    uint64_t granule = (mmfr >> 20) & 15;
    CHECK((granule == 1 || granule == 2) && !(ctl & 0x1005));

    size_t used = 1;
    const uint64_t ram = ATTR_NORMAL | INNER_SHAREABLE;
    for (unsigned j = 0; j < CPU_TABLES; ++j) {
        for (unsigned i = 0; i < TABLE_ENTRIES; ++i) CHECK(!cpu[j][i]);
    }
    for (uint64_t page = start; page < end; page += PAGE)
        CHECK(map(page, page, ram | (page < rw ? READ_ONLY : PXN), &used));
    CHECK(map(UART, UART, PXN, &used));
    if (irq) {
        // Headless virt with GICv3 only. Its distributor, CPU0 redistributor
        // and SGI/PPI frame fit in the same L2 slot as PL011.
        CHECK(!fb && !bytes);
        CHECK(map(0x08000000u, 0x08000000u, PXN, &used));
        CHECK(map(0x080a0000u, 0x080a0000u, PXN, &used));
        CHECK(map(0x080b0000u, 0x080b0000u, PXN, &used));
    }
    CHECK(map(ALIAS, (uintptr_t)data, ram | READ_ONLY | PXN, &used));
    if (fb) {
        CHECK(bytes && bytes <= 16u * 1024 * 1024 && !((fb | bytes) % PAGE));
        CHECK(fb >= 0x40000000 && fb < 0x80000000 && bytes <= 0x80000000 - fb);
        CHECK(fb >= start+0x10000000 || fb+bytes <= start);
        CHECK(bytes == 774u*PAGE || bytes == 143u*PAGE);
        for (uint64_t page = surface; page < surface+texture_bytes; page += PAGE)
            CHECK(map(page, page, (2u << 2) | INNER_SHAREABLE | PXN, &used));
        for (uint64_t page = fb; page < fb+bytes; page += PAGE) CHECK(map(page, page, ram | PXN, &used));
    } else CHECK(!bytes);

    // 32-bit TTBR0 range, TG0=16 KiB, non-cacheable walks. TTBR1 disabled.
    // MAIR 0 = device nGnRnE, 1 = normal non-cacheable, 2 = normal WB
    // for texture backing. PL011 and the optional GIC use Device memory.
    const uint64_t tcr = 32u | (3u << 12) | (2u << 14) | (32u << 16) | (1u << 23) | (1u << 30);
    __asm__ volatile (
        "dsb sy\nmsr mair_el1, %0\nmsr tcr_el1, %1\nisb\n"
        "msr ttbr0_el1, %2\nisb\ntlbi vmalle1\ndsb sy\nisb\n"
        "msr sctlr_el1, %3\nisb"
        : : "r"(UINT64_C(0xff4400)), "r"(tcr), "r"((uintptr_t)cpu), "r"(ctl | 1) : "memory");
    __asm__ volatile ("mrs %0, sctlr_el1" : "=r"(ctl));
    __asm__ volatile ("mrs %0, tcr_el1" : "=r"(actual));
    CHECK((ctl & 1) && actual == tcr);
    CHECK(translate(start + PAGE, false) == start + PAGE);
    CHECK(translate(0x080b0100u, true) == (irq ? 0x080b0100u : UINT64_MAX));
    CHECK(translate(start + PAGE, true) == UINT64_MAX && translate(rw, true) == rw);
    CHECK(translate(ALIAS-1, false) == UINT64_MAX && translate(ALIAS+PAGE, false) == UINT64_MAX);
    CHECK(translate(args, false) == UINT64_MAX && translate(0, false) == UINT64_MAX);
    CHECK(translate(surface-1, false) == UINT64_MAX && translate(surface+texture_bytes, false) == UINT64_MAX);
    int rc = compare_gpu_leaves();
    if (rc || !fb) return rc;
    return compare_framebuffer(fb, bytes);
}
