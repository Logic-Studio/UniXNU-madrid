/* QEMU virt test image only. Never included in the device kernel or distributed as firmware. */
#include <stdint.h>
#include <stddef.h>
#include "MadridPlatform.h"

extern int madrid_test(void);
extern size_t madrid_test_hid_trace(const uint8_t **);
extern const uint8_t *madrid_test_root_trace(unsigned);
extern int madrid_virtual_second(void);
extern int madrid_timer_elapsed(void);
extern int madrid_timer_irq(void);
extern int madrid_test_present(const struct MadridFramebuffer *dst);
extern int madrid_test_translation(uint64_t start, uint64_t args, uint64_t fb, uint64_t bytes, int irq);

static void uart(const char *s)
{
    /* PL011 on QEMU virt. */
    volatile uint32_t *p = (volatile uint32_t *)0x09000000;
    while (*s) {
        while (p[6] & (1u << 5)) {}
        *p = (uint8_t)*s++;
    }
}

static void fail(unsigned at)
{
    char digits[] = "00000\n";
    for (int i = 4; i >= 0; --i, at /= 10) digits[i] += at % 10;
    uart("MADRID-QEMU FAIL ");
    uart(digits);
}

// The freestanding test guest has no C++ runtime. A call through an
// abstract slot must stop the test and remain visible on the serial port.
_Noreturn void __cxa_pure_virtual(void)
{
    fail(59001);
    for (;;) __asm__ volatile("wfe");
}

static void trace_bytes(const char *prefix, const uint8_t *p, size_t n)
{
    static const char hex[] = "0123456789abcdef";
    char line[(13+62)*2+2];
    for (size_t i = 0; i < n; ++i) {
        line[2*i] = hex[p[i] >> 4];
        line[2*i+1] = hex[p[i] & 15];
    }
    line[n*2] = '\n';
    line[n*2+1] = 0;
    uart(prefix);
    uart(line);
}

static int hid_trace(void)
{
    const uint8_t *p = NULL;
    size_t left = madrid_test_hid_trace(&p);
    if (!p || !left || left > 512) return 0;
    unsigned reports = 0;
    while (left) {
        if (left < 13 || !p[12] || p[12] > 62 || 13u + p[12] > left) return 0;
        size_t n = 13u + p[12];
        trace_bytes("MADRID-HID ", p, n);
        ++reports;
        left -= n;
        p += n;
    }
    return reports == 9;
}

#define CHECK(test) do { if (!(test)) { fail(__LINE__); return; } } while (0)

static uint64_t load64(const uint8_t *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static int equal(const uint8_t *a, const char *b)
{
    do {
        if (*a++ != (uint8_t)*b) return 0;
    } while (*b++);
    return 1;
}

static uint32_t crc32(const uint8_t *p, size_t n)
{
    uint32_t v = UINT32_MAX;
    while (n--) {
        v ^= *p++;
        for (unsigned j = 0; j < 8; ++j) v = (v >> 1) ^ (0xedb88320u & (0u - (v & 1u)));
    }
    return ~v;
}

void madrid_qemu_test(const uint8_t *args)
{
    uint64_t el, ctl;
    __asm__ volatile ("mrs %0, CurrentEL" : "=r"(el));
    __asm__ volatile ("mrs %0, sctlr_el1" : "=r"(ctl));
    CHECK(el == 4 && !(ctl & 0x1005));
    uart("MADRID-QEMU EL1 entry\n");
    const uint64_t va = load64(args+8), pa = load64(args+16), size = load64(args+24);
    const uint64_t limit = load64(args+32), tree_va = load64(args+0x60);
    const uint32_t length = (uint32_t)load64(args+0x68);
    CHECK((uint32_t)load64(args) == 0x20002 && equal(args+0x6c, "madrid.qemu=1"));
    CHECK(va == UINT64_C(0xfffffff007004000) && ((va ^ pa) & 0x1ffffff) == 0);
    CHECK(size == 0x10000000 && limit > pa && limit-pa <= size);
    CHECK((uint64_t)args >= pa && (uint64_t)args < limit && !((uint64_t)args & 0x3fff));
    const uint8_t *header = (const uint8_t *)pa;
    CHECK(load64(header) == UINT64_C(0x0100000cfeedfacf));
    const int collection = (uint32_t)load64(header+12) == 12;
    if (collection) {
        // Check the two distinct Mach headers and the skipped 16 KiB file page.
        // This EL1 binary and its initialized data occupy the same VM ranges as
        // in the MH_EXECUTE control, despite their different file offsets.
        const uint8_t *entry = header + 32 + 3*72 + 288;
        const uint8_t *child = header + 4096;
        CHECK((uint32_t)load64(header+16) == 5 && (uint32_t)load64(entry) == 0x80000035);
        CHECK(load64(entry+8) == va+4096 && load64(entry+16) == 4096 && equal(entry+32, "com.apple.kernel"));
        CHECK(load64(child) == load64(header) && (uint32_t)load64(child+12) == 2);
        CHECK(load64(child+32+40) == 4096 && load64(child+104+40) == 32768);
        CHECK(load64(child+104+24) == va+16384 && load64(child+248+272) == va+16384);
        CHECK(load64(header+248+272) == load64(child+248+272));
        CHECK(load64(header+176+40) == load64(child+176+24)-va+16384);
        CHECK(load64(header+176+24)-va+load64(child+176+32) == (uint64_t)args-pa);
        uart("MADRID-QEMU synthetic MH_FILESET absolute offsets and EL1 entry PASS\n");
    } else {
        CHECK((uint32_t)load64(header+12) == 2);
        CHECK(load64(args+0x478) == size);
    }
    CHECK(tree_va >= va && tree_va-va < limit-pa && !(tree_va & 0x3fff));
    const uint64_t table = pa + (tree_va-va);
    CHECK(table == (uint64_t)args+0x4000 && length >= 104 && length <= limit-table && length <= 0x4000);
    const uint8_t *map = (const uint8_t *)table;
    CHECK(load64(map) == UINT64_C(0x100000001) && equal(map+44, "device-tree"));
    uint64_t address = 0, capacity = 0, trust = 0, trust_size = 0;
    const uint8_t *exclusions = NULL;
    // The input is the small synthetic ADT generated by DarwinBoot's Test package.
    // Its memory-map record is independent of the DTB transported as a ramdisk.
    for (unsigned at = 8; at + 52 <= length; at += 4) {
        const uint8_t *prop = map+at;
        if (equal(prop, "darwinboot-memory-excluded")) {
            CHECK(collection && !exclusions && at+36+1024 <= length && (uint32_t)load64(prop+32) == 1024);
            exclusions = prop+36;
        }
        if ((uint32_t)load64(prop+32) != 16) continue;
        if (equal(prop, "RAMDisk")) {
            CHECK(!address);
            address = load64(prop+36);
            capacity = load64(prop+44);
        } else if (equal(prop, "TrustCache")) {
            CHECK(!trust);
            trust = load64(prop+36);
            trust_size = load64(prop+44);
        }
    }
    CHECK(address >= table+length && address < limit && !(address & 0x3fff));
    CHECK(capacity == ((MADRID_DTB_SIZE+16383u) & ~16383u) && capacity <= limit-address);
    CHECK(trust >= address+capacity && trust < limit && !(trust & 0x3fff));
    CHECK(trust_size == 56 && trust_size <= limit-trust);
    if (collection) {
        CHECK(exclusions && pa == 0x6f004000 && limit+0x2000000 < pa+size);
        trace_bytes("MADRID-SPAN ", args+16, 24);
        trace_bytes("MADRID-USABLE ", args+0x478, 8);
        uint64_t cursor = limit+0x2000000, bytes = 0;
        int unused = 0;
        for (unsigned i = 0; i < 64; ++i) {
            const uint8_t *slot = exclusions+16*i;
            uint64_t start = load64(slot), n = load64(slot+8);
            if (!n) {
                CHECK(!start);
                unused = 1;
                continue;
            }
            CHECK(!unused && start >= cursor && start < pa+size && n <= pa+size-start);
            CHECK(!((start | n) & 4095));
            trace_bytes("MADRID-EXCLUDE ", slot, 16);
            bytes += n;
            cursor = start+n;
        }
        CHECK(bytes && load64(args+0x478) == size-bytes);
        uart("MADRID-QEMU final EFI exclusions and usable bytes PASS\n");
    }
    const uint8_t *dtb = (const uint8_t *)address;
    CHECK(crc32(dtb, MADRID_DTB_SIZE) == MADRID_DTB_CRC);
    for (size_t i = MADRID_DTB_SIZE; i < capacity; ++i) CHECK(!dtb[i]);
    uart("MADRID-QEMU boot_args ADT DTB and 16KiB alignment PASS\n");
    const uint64_t fb = load64(args+0x28), pitch = load64(args+0x38);
    const uint64_t width = load64(args+0x40), height = load64(args+0x48);
    const struct MadridBootVideo console = {
        fb, load64(args+0x30), pitch, width, height, load64(args+0x50), 0, 0, 0
    };
    const unsigned match = madrid_console_geometry(&console);
    CHECK(match == (width == 1208 && height == 2624 ? 1u : width == 596 && height == 976 ? 2u : 0u));
    if (fb) {
        CHECK(load64(args+0x30) == 1 && load64(args+0x50) == 32 && width && height && width <= pitch/4);
        uart("MADRID-QEMU GOP handoff PASS\n");
        if (match == 1) {
            CHECK(pitch == 4832);
            uart("MADRID-QEMU DSI-1 geometry 1208x2624 PASS\n");
        } else if (match == 2) {
            CHECK(pitch == 2384);
            uart("MADRID-QEMU DSI-2 geometry 596x976 PASS\n");
        } else {
            uart("MADRID-QEMU generic geometry PASS\n");
        }
    } else {
        CHECK(!pitch && !width && !height && !load64(args+0x30) && !load64(args+0x50));
        uart("MADRID-QEMU headless handoff PASS\n");
    }
    // The test selector has verified BGRX and an exclusive allocation
    // rounded up to whole CPU pages. Keep all boot_args reads before MMU.
    const uint64_t count = match ? pitch * height : 0;
    const uint64_t span = (count + 16383) & ~UINT64_C(16383);
    if (match) {
        CHECK(fb && !(fb % 16384) && (fb >= limit || fb+span <= pa));
        CHECK(span == (match == 1 ? 774 : 143) * 16384u);
    }
    uint64_t features;
    __asm__ volatile ("mrs %0, id_aa64mmfr0_el1" : "=r"(features));
    if ((features >> 20) & 15) {
        if (!fb) {
            int secondary = madrid_virtual_second();
            if (secondary) { fail(8000 + (unsigned)secondary); return; }
            uart("MADRID-QEMU Cortex-A710 PSCI HVC CPU1 context and virtual timer PASS\n");
        }
        uart("MADRID-QEMU 16KiB translation start\n");
        int translation = madrid_test_translation(pa, (uint64_t)args, match ? fb : 0, span, !fb);
        if (translation) {
            fail(6000 + (unsigned)translation);
            return;
        }
        uart("MADRID-QEMU EL1 16KiB MMU and four inactive 4KiB GPU leaves PASS\n");
        if (!fb) {
            CHECK(madrid_timer_elapsed());
            uart("MADRID-QEMU CPU0 62500000 Hz masked virtual timer after 16KiB switch PASS\n");
            int irq = madrid_timer_irq();
            if (irq) { fail(8100 + (unsigned)irq); return; }
            uart("MADRID-QEMU CPU0 GICv3 virtual timer PPI 27 IRQ and EOI twice PASS\n");
        }
    } else {
        CHECK(!match);
        uart("MADRID-QEMU control without 16KiB translation\n");
    }
    if (match) {
        uart(match == 1 ? "MADRID-QEMU DSI-1 774 CPU pages and 3096 GPU leaves PASS\n" :
                          "MADRID-QEMU DSI-2 143 CPU pages and 572 GPU leaves PASS\n");
        struct MadridFramebuffer dst = {
            console, (volatile uint32_t *)fb, fb, count, 1, match, MADRID_BGRX8888
        };
        int present = madrid_test_present(&dst);
        if (present) { fail(7000 + (unsigned)present); return; }
        uart(match == 1 ? "MADRID-QEMU DSI-1 NativeMetal wait 501 pitch 4864 pages 779 leaves 3116 retired PASS\n" :
                          "MADRID-QEMU DSI-2 NativeMetal wait 502 pitch 2560 pages 153 leaves 612 retired PASS\n");
        __asm__ volatile ("dsb sy" ::: "memory");
        uart(match == 1 ? "MADRID-QEMU DSI-1 BGRX scanout PASS\n" :
                          "MADRID-QEMU DSI-2 BGRX scanout PASS\n");
    }
    int result = madrid_test();
    if (result) { fail((unsigned)result); return; }
    for (unsigned i = 0; i < 2; ++i) {
        const uint8_t *read = madrid_test_root_trace(i);
        CHECK(read);
        trace_bytes("MADRID-ROOT ", read, 24);
    }
    CHECK(hid_trace());
    uart("MADRID-QEMU portable drivers PASS\n");
}
