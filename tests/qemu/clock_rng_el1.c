// SPDX-License-Identifier: BSD-2-Clause-Patent
// Freestanding QEMU virt only. PL031 alarm and modern VirtIO RNG queue.
#include "virtio_mmio.h"

__asm__(".section .text.entry,\"ax\"\n.global _start\n_start:\n"
        "msr daifset, #15\nldr x1, =0x40800000\nmov sp, x1\nbl run\n"
        "movz x0, #8\nmovk x0, #0x8400, lsl #16\nhvc #0\n1: wfi\nb 1b\n"
        ".ltorg\n.previous");

enum { UART = 0x09000000, PL031 = 0x09010000, HZ = 62500000,
       DEVICE_RNG = 4, QUEUE = 4, REQUESTS = 8, BYTES = 64 };
#define READ(r) ({ uint64_t v; __asm__ volatile ("mrs %0, " #r : "=r"(v)); v; })
#define RTC(offset) (*(volatile uint32_t *)(uintptr_t)(PL031 + (offset)))
#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)

static void emit(unsigned c)
{
    volatile uint32_t *uart = (volatile uint32_t *)UART;
    while (uart[6] & 32) {}
    *uart = c;
}

static void print(const char *s)
{
    while (*s) emit(*s++);
}

static void number(unsigned n)
{
    if (n >= 10) number(n / 10);
    emit('0' + n % 10);
}

static uint64_t now(void)
{
    __asm__ volatile ("isb" ::: "memory");
    return READ(cntvct_el0);
}

static int rtc_test(void)
{
    static const uint8_t id[] = {0x31, 0x10, 0x14, 0, 0x0d, 0xf0, 5, 0xb1};
    CHECK(READ(CurrentEL) == 4 && READ(cntfrq_el0) == HZ);
    for (unsigned i = 0; i < sizeof(id); ++i) CHECK(RTC(0xfe0 + i*4) == id[i]);
    CHECK(RTC(0x0c) == 1 && RTC(0x14) == 0 && RTC(0x18) == 0);

    // Use consecutive second edges. The first read can occur anywhere
    // within a second, so it is unsuitable as the start of the interval.
    uint32_t base = RTC(0);
    uint64_t end = now() + HZ * 2;
    while (RTC(0) == base) CHECK(now() < end);
    uint64_t start = now();
    CHECK(RTC(0) == base + 1);
    RTC(0x10) = 1;
    RTC(4) = base + 2;
    CHECK(RTC(4) == base + 2 && RTC(0x18) == 0);
    __asm__ volatile ("msr cntv_cval_el0, %0\nmsr cntv_ctl_el0, %1\nisb"
                      : : "r"(start + HZ), "r"(UINT64_C(3)) : "memory");
    CHECK((READ(cntv_ctl_el0) & 7) == 3);
    end = start + HZ + HZ/100;
    while (RTC(0) == base + 1) CHECK(now() < end);
    uint64_t elapsed = now() - start;
    CHECK(elapsed >= HZ - HZ/100 && elapsed <= HZ + HZ/100);
    CHECK(RTC(0) == base + 2);
    while (!RTC(0x18) || !(READ(cntv_ctl_el0) & 4)) CHECK(now() < end);
    CHECK(RTC(0x14) == 1 && RTC(0x18) == 1 && now() >= start + HZ);
    __asm__ volatile ("msr cntv_ctl_el0, xzr\nisb" ::: "memory");
    RTC(0x10) = 0;
    CHECK(RTC(0x18) == 0 && RTC(0x14) == 1);
    RTC(0x1c) = 1;
    CHECK(RTC(0x14) == 0);
    print("PL031 seconds=1 ticks="); number(elapsed); print(" alarm=cleared\n");
    return 0;
}

static _Alignas(16) struct { uint64_t address; uint32_t length; uint16_t flags, next; } desc[QUEUE];
static volatile struct { uint16_t flags, index, ring[QUEUE]; } avail;
static volatile struct { uint16_t flags, index; struct { uint32_t id, length; } ring[QUEUE]; } used;
static volatile uint8_t dma[BYTES];

static void wipe(void)
{
    for (unsigned i = 0; i < BYTES; ++i) dma[i] = 0;
    vq_barrier();
}

static int rng_test(void)
{
    uintptr_t base = vq_find(DEVICE_RNG, 0);
    CHECK(base && !vq_find(DEVICE_RNG, 1) && vq_negotiate(base, 0, 0));
    CHECK(vq_setup(base, 0, QUEUE, desc, &avail, &used) && vq_ready(base));
    // Keep one request in flight. Reuse each slot after a full turn.
    for (unsigned n = 0; n < REQUESTS; ++n) {
        unsigned i = n % QUEUE;
        desc[i].address = (uintptr_t)dma;
        desc[i].length = BYTES;
        desc[i].flags = 2; // VIRTQ_DESC_F_WRITE
        avail.ring[i] = i;
        vq_barrier();
        avail.index = n + 1;
        vq_barrier();
        vq_write(base, 0x50, 0);
        uint64_t end = now() + HZ;
        while (used.index == n || !(vq_read(base, 0x60) & 1)) CHECK(now() < end);
        vq_barrier();
        CHECK(used.index == n + 1 && used.ring[i].id == i && used.ring[i].length == BYTES);
        vq_write(base, 0x64, 1);
        CHECK(!(vq_read(base, 0x60) & 1));
        // Verify DMA changed the zeroed region. Never export any sample.
        unsigned changed = 0;
        for (unsigned j = 0; j < BYTES; ++j) changed |= dma[j];
        wipe();
        CHECK(changed);
    }
    vq_write(base, 0x70, 0);
    CHECK(vq_read(base, 0x70) == 0);
    print("RNG requests="); number(used.index);
    print(" bytes="); number(used.index * BYTES); print(" cleared\n");
    return 0;
}

void run(void)
{
    int error = rtc_test();
    if (!error) error = rng_test();
    wipe();
    if (error) {
        print("MR-CLOCK-RNG FAIL line="); number(error); emit('\n');
    } else {
        print("MR-CLOCK-RNG PASS\n");
    }
}
