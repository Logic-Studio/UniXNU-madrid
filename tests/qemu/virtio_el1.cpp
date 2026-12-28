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
#if defined(MADRID_COW_EL1) || defined(MADRID_QEMU_OVERLAY)
enum { kIOReturnNotWritable = 4 };
static uint32_t madrid_qemu_write_requests, madrid_qemu_write_failures;
#endif
enum { kernel_task, kIODirectionInOut, kIOMemoryPhysicallyContiguous, kMillisecondScale };
alignas(16384) static unsigned char ring[4096];
alignas(16384) static unsigned char payload[65536];
#ifdef MADRID_LUNS_EL1
#include "MadridVirtualLuns.h"
#include "MadridWiring.inc"
alignas(16384) static unsigned char otherRing[4096];
alignas(16384) static unsigned char otherPayload[65536];
static bool secondQueue;

extern "C" void *memcpy(void *dst, const void *src, size_t bytes) {
    auto *p = static_cast<unsigned char *>(dst);
    auto *q = static_cast<const unsigned char *>(src);
    for (size_t i = 0; i < bytes; ++i) p[i] = q[i];
    return dst;
}
#endif
static uint32_t native_virtio_read_requests, native_virtio_read_failures;

struct IOBufferMemoryDescriptor {
    void *ptr;
    size_t length;
    static IOBufferMemoryDescriptor *inTaskWithOptions(int, unsigned, size_t len, size_t alignment) {
        static IOBufferMemoryDescriptor first{ring, sizeof(ring)}, second{payload, sizeof(payload)};
        if (alignment != 4096) return nullptr;
#ifdef MADRID_LUNS_EL1
        static IOBufferMemoryDescriptor third{otherRing, sizeof(otherRing)}, fourth{otherPayload, sizeof(otherPayload)};
        if (secondQueue) return len == sizeof(otherRing) ? &third : len == sizeof(otherPayload) ? &fourth : nullptr;
#endif
        return len == sizeof(ring) ? &first : len == sizeof(payload) ? &second : nullptr;
    }
    uintptr_t getPhysicalSegment(unsigned off, IOByteCount *bytes) const {
        *bytes = length;
        return off ? 0 : reinterpret_cast<uintptr_t>(ptr);
    }
    void *getBytesNoCopy() const { return ptr; }
};

// The writable probe and QEMU kernel share the same adaptation of the pinned queue.
#include "Queue.inc"

#if !defined(MADRID_LUNS_EL1) && !defined(MADRID_COW_EL1)
struct Window { uint64_t sector; uint32_t bytes, crc; };
struct Medium { uint64_t sectors; const Window *windows; size_t count; };
#endif
#include "Media.inc"

static uint32_t crc32(const uint8_t *bytes, uint32_t length) {
    uint32_t sum = ~0u;
    while (length--) {
        sum ^= *bytes++;
        for (unsigned i = 0; i < 8; i++) sum = (sum >> 1) ^ ((sum & 1) ? 0xedb88320u : 0u);
    }
    return ~sum;
}

#ifdef MADRID_COW_EL1
#include "cow_el1.inc"
#elif defined(MADRID_LUNS_EL1)
#ifdef MADRID_LUN_CLIENT_EL1
#include "root_client.inc"
#else
static bool readBlocks(void *owner, unsigned index, uint64_t sector, void *out, uint32_t bytes) {
    auto *pair = static_cast<NativeVirtioBlock **>(owner);
    NativeVirtioBlock *unit = pair[index];
    if (!unit || unit->readSectors(sector, bytes) != kIOReturnSuccess) return false;
    memcpy(out, unit->transferMemory->getBytesNoCopy(), bytes);
    return true;
}
#endif

static void testLuns() {
    static unsigned char page[MADRID_STORAGE_PAGE], result[MADRID_STORAGE_PAGE];
    NativeVirtioBlock disks[2]{}, *units[2]{};
#ifndef MADRID_LUN_CLIENT_EL1
    constexpr uint64_t epoch = 37;
    static unsigned char workspace[20*MADRID_UFS_LBA];
    static uint16_t indexes[128];
    static const uint8_t pins[2][32] = MADRID_ROOT_HASHES;
    MadridVirtualLuns bus{epoch, {}, readBlocks, units};
#endif
    unsigned found = 0;
    for (unsigned i = 0; i < 32; i++) {
        uintptr_t mmio = 0x0a000000 + 512*i;
        if (!*reinterpret_cast<volatile uint32_t *>(mmio+8)) continue;
        CHECK(found < 2);
        secondQueue = found == 1;
        NativeVirtioBlock &disk = disks[found++];
        disk.registers = mmio;
        CHECK(disk.read32(0) == 0x74726976 && disk.read32(4) == 2 && disk.read32(8) == 2);
        disk.ownsDevice = true;
        CHECK(disk.configureQueue());
        const unsigned n = disk.capacity == 8ULL*257824767 ? 0 : 1;
        CHECK(!units[n] && (!n || disk.capacity == 8ULL*200001));
        units[n] = &disk;
#ifndef MADRID_LUN_CLIENT_EL1
        bus.sectors[n] = disk.capacity;
#endif
    }
    CHECK(found == 2);
#ifdef MADRID_LUN_CLIENT_EL1
    bool rejected = false;
    CHECK(lunfixture::exercise(units, page, result, rejected));
    if (rejected) {
        CHECK(!native_virtio_read_failures && native_virtio_read_requests == 9);
        CHECK(disks[0].reset() && disks[1].reset());
        print("Madrid SHNGROOT rejected before publication\n");
        return;
    }
    print("Madrid root clients and SHNGROOT SHA-256 verified\n");
#else
    MadridScsiPort port{epoch, madrid_virtual_receive, &bus};
    MadridScsiVolume volume{};
    CHECK(madrid_scsi_open(&volume, 16, 1, &port, workspace, sizeof(workspace), indexes, 128));
    CHECK(madrid_scsi_read(&volume, epoch, 0, page, sizeof(page)));
    for (unsigned i = 0; i < sizeof(TestHeader); ++i) CHECK(TestHeader[i] == page[i]);
    CHECK(madrid_root_decode(&volume.layout, epoch, page, sizeof(TestHeader), TestHeader+4064, pins, &volume.root));
    CHECK(madrid_scsi_read(&volume, epoch, (257824761u-4870151u)/4, page, sizeof(page)));
    for (auto byte : page) CHECK(!byte);
    print("Virtual LUNs GPT and SHNGROOT verified\n");
    for (const Window &w : Windows) {
        CHECK(madrid_root_blocks(&volume, epoch, w.disk) == Sectors[w.disk]);
        CHECK(madrid_root_read(&volume, epoch, w.disk, w.first, result, w.bytes, page, sizeof(page)));
        CHECK(crc32(result, w.bytes) == w.crc);
    }
    for (unsigned i = 0; i < 2; ++i) {
        CHECK(!madrid_root_read(&volume, epoch, i, Sectors[i]-1, result, 1024, page, sizeof(page)));
    }
    MadridScsiResult response{};
    uint8_t command[16] = {0x8a};
    command[13] = 1;
    CHECK(!port.receive(&bus, epoch, 0, command, result, 4096, &response));
    command[0] = 0x88;
    CHECK(!port.receive(&bus, epoch+1, 0, command, result, 4096, &response));
    CHECK(!port.receive(&bus, epoch, 1, command, result, 4096, &response));
    CHECK(!port.receive(&bus, epoch, 0, command, result, 512, &response));
    memset(command+2, 0xff, 8);
    CHECK(!port.receive(&bus, epoch, 0, command, result, 4096, &response));
    CHECK(madrid_scsi_close(&volume, epoch));
#endif
#ifdef MADRID_QEMU_OVERLAY
    CHECK(native_virtio_read_requests == TestRequests-2+8 && !native_virtio_read_failures);
    CHECK(madrid_qemu_write_requests == 4 && !madrid_qemu_write_failures);
#else
    CHECK(native_virtio_read_requests == TestRequests-2 && !native_virtio_read_failures);
#endif
    CHECK(disks[0].reset() && disks[1].reset());
    print("Virtual LUNs APFS windows verified\n");
#ifdef MADRID_QEMU_OVERLAY
    print("Madrid root clients writable PASS\n");
#else
    print("V57AP VirtIO read-only PASS\n");
#endif
}
#endif

static void test() {
    uint64_t el, ctl;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(ctl));
    CHECK(el == 4 && !(ctl & 0x1005));
#ifdef MADRID_COW_EL1
    testWritable();
#elif defined(MADRID_LUNS_EL1)
    testLuns();
#else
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
#endif
}

extern "C" __attribute__((used, noreturn)) void entry() {
    test();
    for (;;) __asm__ volatile("wfi");
}

extern "C" __attribute__((naked, noreturn, section(".text.start"))) void _start() {
    __asm__ volatile("msr daifset, #0xf\nmov x0, #0x4f000000\nmov sp, x0\nb entry");
}
