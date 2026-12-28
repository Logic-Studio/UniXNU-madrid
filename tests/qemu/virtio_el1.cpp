// SPDX-License-Identifier: BSD-2-Clause-Patent
// Bare EL1 adapter for the pinned driver's read-only queue. No Apple code or IOKit runtime.
// DMA addresses equal physical addresses here, with MMU and caches off.
#include <stdint.h>
#include <stddef.h>

static void print(const char *s) {
    auto *uart = reinterpret_cast<volatile uint32_t *>(0x09000000);
    while (*s) {
        while (uart[6] & 32) {}
        uart[0] = static_cast<unsigned char>(*s++);
    }
}

#define CHECK(expr) do { if (!(expr)) { print("FAIL " #expr "\n"); return; } } while (0)

static uint64_t mach_absolute_time() {
    uint64_t now;
    __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(now));
    return now;
}

static void clock_interval_to_deadline(uint32_t ms, unsigned, uint64_t *when) {
    uint64_t hz;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(hz));
    *when = mach_absolute_time() + ms*hz/1000;
}

static void IODelay(unsigned us) {
    const uint64_t until = mach_absolute_time() + 63*us;
    while (mach_absolute_time() < until) {}
}

extern "C" void *memset(void *dst, int value, size_t len) {
    auto *p = static_cast<unsigned char *>(dst);
    while (len--) *p++ = static_cast<unsigned char>(value);
    return dst;
}

static void bzero(void *p, size_t n) { memset(p, 0, n); }
using IOByteCount = uint64_t;
using IOOptionBits = uint32_t;
using IOReturn = int;
enum { kIOReturnSuccess, kIOReturnBadArgument, kIOReturnTimeout, kIOReturnIOError };
enum { kernel_task, kIODirectionInOut, kIOMemoryPhysicallyContiguous, kMillisecondScale };
alignas(16384) static unsigned char ring[4096];
alignas(16384) static unsigned char payload[65536];
static uint32_t native_virtio_read_requests, native_virtio_read_failures;

struct IOBufferMemoryDescriptor {
    void *ptr;
    size_t length;
    static IOBufferMemoryDescriptor *inTaskWithOptions(int, unsigned, size_t len, size_t alignment) {
        static IOBufferMemoryDescriptor first{ring, sizeof(ring)}, second{payload, sizeof(payload)};
        if (alignment != 4096) return nullptr;
        return len == sizeof(ring) ? &first : len == sizeof(payload) ? &second : nullptr;
    }
    uintptr_t getPhysicalSegment(unsigned off, IOByteCount *bytes) const {
        *bytes = length;
        return off ? 0 : reinterpret_cast<uintptr_t>(ptr);
    }
    void *getBytesNoCopy() const { return ptr; }
};

// Generated in a private build directory. The register accesses, queue setup,
// reset and read path come verbatim from the pinned VirtioMmioBlock component.
#include "Queue.inc"

struct Window { uint64_t sector; uint32_t bytes, crc; };
struct Medium { uint64_t sectors; const Window *windows; size_t count; };
#include "Media.inc"

static uint32_t crc32(const uint8_t *bytes, uint32_t length) {
    uint32_t sum = ~0u;
    while (length--) {
        sum ^= *bytes++;
        for (unsigned i = 0; i < 8; i++) sum = (sum >> 1) ^ ((sum & 1) ? 0xedb88320u : 0u);
    }
    return ~sum;
}

static void test() {
    uint64_t el, ctl;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(ctl));
    CHECK(el == 4 && !(ctl & 0x1005));
    unsigned mask = 0;
    for (unsigned i = 0; i < 32; i++) {
        NativeVirtioBlock disk{};
        disk.registers = 0x0a000000 + 512*i;
        if (!disk.read32(8)) continue;
        CHECK(disk.read32(0) == 0x74726976 && disk.read32(4) == 2 && disk.read32(8) == 2);
        disk.ownsDevice = true;
        CHECK(disk.configureQueue());
        const unsigned index = disk.capacity == media[0].sectors ? 0 : 1;
        const Medium &expected = media[index];
        CHECK(disk.capacity == expected.sectors && !(mask & (1u << index)));
        mask |= 1u << index;
        uint32_t before = native_virtio_read_requests;
        for (size_t n = 0; n < expected.count; n++) {
            const Window &item = expected.windows[n];
            CHECK(disk.readSectors(item.sector, item.bytes) == kIOReturnSuccess);
            CHECK(crc32(payload, item.bytes) == item.crc);
        }
        CHECK(disk.readSectors(disk.capacity, 512) == kIOReturnBadArgument);
        CHECK(disk.readSectors(disk.capacity-1, 1024) == kIOReturnBadArgument);
        CHECK(disk.readSectors(0, 513) == kIOReturnBadArgument);
        CHECK(native_virtio_read_requests == before+expected.count && !native_virtio_read_failures);
        CHECK(disk.reset());
        print(index ? "SystemOS verified\n" : "OS verified\n");
    }
    CHECK(mask == 3);
    print("V57AP VirtIO read-only PASS\n");
}

extern "C" __attribute__((used, noreturn)) void entry() {
    test();
    for (;;) __asm__ volatile("wfi");
}

extern "C" __attribute__((naked, noreturn, section(".text.start"))) void _start() {
    __asm__ volatile("msr daifset, #0xf\nmov x0, #0x4f000000\nmov sp, x0\nb entry");
}
