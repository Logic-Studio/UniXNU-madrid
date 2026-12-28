// Bare EL1 test for the explicitly assigned PCI device on QEMU virt only.
// No firmware services, kernel collection, or physical storage access.
#include "MadridUfs.h"
#include "MadridRootTest.inc"

#ifdef MADRID_UFS_ORIGINAL
#include "MadridWiring.inc"
static const uint8_t TestPins[2][32] = MADRID_ROOT_HASHES;

static uint32_t crc32(const uint8_t *p, uint32_t n)
{
    uint32_t crc = ~0u;
    while (n--) {
        crc ^= *p++;
        for (unsigned i = 0; i < 8; i++)
            crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0u);
    }
    return ~crc;
}
#else
enum { TestRequests = 16 };
#endif

#ifndef MADRID_UFS_VIRT_TEST
#error "QEMU test only"
#endif

enum { PAGE = MADRID_STORAGE_PAGE, HOST = 0x14000000, ECAM = 0x3f020000, EPOCH = 37 };
static _Alignas(PAGE) uint8_t list[PAGE], data[PAGE];
static uint8_t work[20*MADRID_UFS_LBA], out[PAGE], scratch[PAGE];
static uint16_t indexes[128];
static unsigned submits;
static unsigned first_length;

void *memcpy(void *dst, const void *src, size_t n)
{
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dst)[i] = ((const uint8_t *)src)[i];
    return dst;
}

void *memset(void *dst, int value, size_t n)
{
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dst)[i] = (uint8_t)value;
    return dst;
}

static void serial(const char *s)
{
    volatile uint32_t *p = (volatile uint32_t *)0x09000000;
    while (*s) {
        while (p[6] & 32) {}
        *p = (uint8_t)*s++;
    }
}

static void hex(uint64_t v, unsigned n)
{
    char line[17];
    for (unsigned i = n; i; i--, v >>= 4) line[i-1] = "0123456789abcdef"[v&15];
    line[n] = 0;
    serial(line);
}

static inline void barrier(void) { __asm__ volatile("dsb sy" ::: "memory"); }
static uint32_t read_reg(unsigned off) { return *(volatile uint32_t *)(uintptr_t)(HOST+off); }
static void write_reg(unsigned off, uint32_t v) {
    *(volatile uint32_t *)(uintptr_t)(HOST+off) = v;
    barrier();
}
static bool wait_for(unsigned off, unsigned mask, unsigned value)
{
    for (unsigned n = 0; n < 1000000; ++n) if ((read_reg(off) & mask) == value) return true;
    return false;
}

#define CHECK(expr) do { if (!(expr)) { serial("MR-UFS FAIL "); hex(__LINE__, 4); serial("\n"); return; } } while (0)

static bool ring(void)
{
    if (read_reg(0x58) || !(read_reg(0x60)&1)) return false;
    write_reg(0x20, 1);
    barrier();
    write_reg(0x58, 1);
    if (!wait_for(0x58, 1, 0) || !wait_for(0x20, 1, 1)) return false;
    barrier();
    write_reg(0x20, 1);
    return true;
}

static bool submit(void *ctx, uint64_t epoch, unsigned tag, uint32_t bytes)
{
    if (ctx != list || tag || epoch != EPOCH || ++submits > TestRequests) return false;
    const uint8_t *cmd = list + MADRID_UFS_COMMAND;
    const uint8_t *rsp = list + MADRID_UFS_RESPONSE;
    if (cmd[1] != 0x40 || (cmd[16] != 0x88 && cmd[16] != 0x9e) || !ring()) return false;
    if (submits == 1) first_length = (unsigned)rsp[10]*256 + rsp[11];
    serial("MR-UFS RX ");
    hex(cmd[2], 2); hex(cmd[16], 2);
    for (unsigned i = 18; i < 26; i++) hex(cmd[i], 2);
    hex(bytes, 8); hex(list[8], 2);
    for (unsigned i = 0; i < 16; i++) hex(rsp[i], 2);
    hex(rsp[32], 2); hex(rsp[33], 2);
    serial("\n");
    return true;
}

// A TEST UNIT READY consumes the virtual device's power-on unit attention.
// Only this QEMU harness issues it. No data descriptor is supplied.
static bool ready(unsigned lun)
{
    for (unsigned i = 0; i < 2; ++i) {
        memset(list, 0, PAGE);
        list[3] = 0x11;
        list[8] = 15;
        uintptr_t base = (uintptr_t)(list + MADRID_UFS_COMMAND);
        for (unsigned j = 0; j < 8; j++) list[16+j] = (uint8_t)(base >> (8*j));
        list[24] = 16;
        list[26] = 128;
        uint8_t *cmd = list + MADRID_UFS_COMMAND, *rsp = list + MADRID_UFS_RESPONSE;
        cmd[0] = 1;
        cmd[2] = (uint8_t)lun;
        if (!ring() || list[8] || rsp[0] != 0x21 || rsp[2] != lun || rsp[3]) return false;
        if (!rsp[6] && !rsp[7]) return true;
        if (rsp[7] != 2 || (rsp[36]&15) != 6) return false;
    }
    return false;
}

static void test(void)
{
    uint64_t el, ctl;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(ctl));
    CHECK(el == 4 && !(ctl & 0x1005));
    serial("MR-UFS EL1 virt\n");
    volatile uint32_t *pci = (volatile uint32_t *)ECAM;
    CHECK(pci[0] == 0x00131b36 && (pci[1]&7) == 0);
    // virt,highmem=off, bus 0 device 4. Assign only the emulated BAR.
    pci[4] = HOST;
    *(volatile uint16_t *)(ECAM+4) = 6;
    barrier();
    CHECK((pci[4]&~15u) == HOST && (pci[1]&7) == 6);
    CHECK(!read_reg(0x34));
    write_reg(0x34, 1);
    CHECK(wait_for(0x34, 1, 1) && wait_for(0x30, 8, 8));
    write_reg(0x94, 0);
    write_reg(0x98, 0);
    write_reg(0x9c, 0);
    write_reg(0x90, 0x16);
    CHECK(wait_for(0x20, 1024, 1024) && !read_reg(0x98) && (read_reg(0x30)&15)==15);
    write_reg(0x20, 1024);
    write_reg(0x50, (uint32_t)(uintptr_t)list);
    write_reg(0x54, 0);
    write_reg(0x60, 1);
    serial("MR-UFS PCI 1b36:0013 legacy queue\n");
    CHECK(ready(0) && ready(4));
    serial("MR-UFS LUN0 LUN4 ready\n");
    struct MadridUfsQueue q = {EPOCH, (uintptr_t)list, (uintptr_t)data, list, data, submit, list, 0, false, false};
    struct MadridScsiPort port = {EPOCH, madrid_ufs_receive, &q};
    struct MadridScsiVolume v = {0};
    if (!madrid_scsi_open(&v, 16, 1, &port, work, sizeof(work), indexes, 128)) {
        CHECK(!v.busy && !v.port.receive && !v.port.generation && !v.layout.generation && !q.busy);
        if (submits == 1 && q.failed && first_length == 512) {
            serial("MR-UFS response length rejected\n");
            return;
        }
        CHECK(submits == 10 && !q.failed);
        serial("MR-UFS GPT rejected\n");
        return;
    }
    CHECK(submits == 10 && v.layout.first_lba == 4870151 && v.layout.last_lba == 257824761);
    serial("MR-UFS primary and backup GPT PASS\n");
    CHECK(madrid_scsi_read(&v, EPOCH, 0, scratch, PAGE));
    for (unsigned i = 0; i < sizeof(TestHeader); i++) CHECK(scratch[i] == TestHeader[i]);
    CHECK(madrid_root_decode(&v.layout, EPOCH, scratch, sizeof(TestHeader), TestHeader+4064, TestPins, &v.root));
    CHECK(madrid_scsi_read(&v, EPOCH, (257824761u-4870151u)/4, scratch, PAGE));
#ifdef MADRID_UFS_ORIGINAL
    for (unsigned i = 0; i < PAGE; i++) CHECK(scratch[i] == 0);
    serial("MR-UFS V57AP SHNGROOT PASS\n");
    for (unsigned i = 0; i < sizeof(Windows)/sizeof(*Windows); i++) {
        const struct Window *w = &Windows[i];
        CHECK(madrid_root_blocks(&v, EPOCH, w->disk) == Sectors[w->disk]);
        CHECK(madrid_root_read(&v, EPOCH, w->disk, w->first, out, w->bytes, scratch, PAGE));
        CHECK(crc32(out, w->bytes) == w->crc);
        for (unsigned j = 0; j < PAGE; j++) CHECK(scratch[j] == 0);
    }
    for (unsigned i = 0; i < 2; i++) {
        CHECK(!madrid_root_read(&v, EPOCH, i, Sectors[i], out, 512, scratch, PAGE));
        CHECK(!madrid_root_read(&v, EPOCH, i, Sectors[i]-1, out, 1024, scratch, PAGE));
    }
    serial("MR-UFS V57AP APFS windows PASS\n");
#else
    for (unsigned i = 0; i < PAGE; i++) CHECK(scratch[i] == (i < 12288 ? 'a'+i/4096 : 0));
    serial("MR-UFS SHNGROOT and partial tail PASS\n");
    for (unsigned n = 0; n < 2; n++) {
        unsigned first = n ? 3 : 31, bytes = n ? PAGE : 1024;
        CHECK(madrid_root_blocks(&v, EPOCH, n) == (n ? 35 : 33));
        CHECK(madrid_root_read(&v, EPOCH, n, first, out, bytes, scratch, PAGE));
        for (unsigned i = 0; i < bytes; i++) CHECK(out[i] == (n ? 0x80 : 0x20)+first+i/512);
        CHECK(!madrid_root_read(&v, EPOCH, n, first+1, out, bytes, scratch, PAGE));
    }
#endif
    CHECK(submits == TestRequests && !q.busy && !q.failed && madrid_scsi_close(&v, EPOCH));
    CHECK(!madrid_scsi_read(&v, EPOCH, 0, scratch, PAGE) && submits == TestRequests);
    write_reg(0x60, 0);
    CHECK(!read_reg(0x58));
    serial("MR-UFS OS SystemOS read-only PASS\n");
}

__attribute__((used, noreturn)) void entry(void)
{
    test();
    for (;;) __asm__ volatile("wfi");
}

__attribute__((section(".text.start"), naked, noreturn)) void _start(void)
{
    __asm__ volatile("msr daifset, #0xf\nmov x0, #0x4f000000\nmov sp, x0\nb entry");
}
