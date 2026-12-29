// SPDX-License-Identifier: BSD-2-Clause-Patent
// Two independent boots of the same EL1 payload. No filesystem driver runs here.
#include "virtio_guest.h"

enum {
    PAGE = 4096, CAPACITY = 512 << 20, SECTOR = 512,
    READ = 0, WRITE = 1, FLUSH = 4,
    F_RO = 1 << 5, F_BLK_SIZE = 1 << 6, F_FLUSH = 1 << 9,
    NEXT = 1, DEVICE_WRITES = 2,
};

static const uint8_t seed[PAGE] = "MADRID-DODGE-DATA-24A446-SEED\n";
static const uint8_t marker[PAGE] = "MADRID-DODGE-DATA-24A446-COLD-BOOT\n";
static volatile struct vq_small queue;
static volatile struct {
    uint32_t type, reserved;
    uint64_t sector;
} request;
static volatile uint8_t status, page[PAGE] __attribute__((aligned(PAGE)));

static int transfer(uintptr_t base, unsigned type, uint64_t offset) {
    request.type = type;
    request.reserved = 0;
    request.sector = type == FLUSH ? 0 : offset / SECTOR;
    status = 0xff;
    queue.desc[0].address = (uintptr_t)&request;
    queue.desc[0].length = sizeof(request);
    queue.desc[0].flags = NEXT;
    queue.desc[0].next = type == FLUSH ? 2 : 1;
    queue.desc[1].address = (uintptr_t)page;
    queue.desc[1].length = PAGE;
    queue.desc[1].flags = NEXT | (type == READ ? DEVICE_WRITES : 0);
    queue.desc[1].next = 2;
    queue.desc[2].address = (uintptr_t)&status;
    queue.desc[2].length = 1;
    queue.desc[2].flags = DEVICE_WRITES;
    uint16_t previous = queue.avail.index;
    vq_post(base, 0, &queue, 0);
    // A host flush can exceed the common queue's one-second polling budget.
    // Keep exactly one request outstanding and never retry a failed flush.
    if (type == FLUSH) {
        uint64_t deadline = vq_ticks() + 10 * vq_hz();
        while (queue.used.index == previous) {
            if (vq_ticks() >= deadline) {
                print("FLUSH timed out\n");
                return 0;
            }
        }
    }
    unsigned expected = type == READ ? PAGE + 1 : 1;
    if (!vq_complete(&queue, expected, expected)) {
        print("Invalid or missing block completion\n");
        return 0;
    }
    if (status != 0) print(status == 2 ? "Unsupported request\n" : "Block I/O error\n");
    return status == 0;
}

static int verify(uintptr_t base, uint64_t offset, const uint8_t *expected) {
    for (unsigned i = 0; i < PAGE; ++i) page[i] = 0xff;
    if (!transfer(base, READ, offset)) return 0;
    for (unsigned i = 0; i < PAGE; ++i)
        if (page[i] != expected[i]) return 0;
    return 1;
}

static void probe(void) {
    // QEMU loads <4sIQ> into RAM before starting the CPU.
    const volatile struct { uint32_t magic, cold; uint64_t offset; } *control = (void *)0x41000000;
    unsigned cold = control->cold;
    uint64_t offset = control->offset;
    CHECK(control->magic == 0x3147444d && cold <= 1); // MDG1
    CHECK(offset <= CAPACITY - PAGE && offset % PAGE == 0);
    uintptr_t base = vq_find(2, 0);
    CHECK(base && !vq_find(2, 1));
    vq_write(base, 0x14, 0);
    CHECK(!!(vq_read(base, 0x10) & F_RO) == cold);
    CHECK(vq_negotiate(base, F_BLK_SIZE | (cold ? F_RO : F_FLUSH), 0));
    CHECK(vq_read(base, 0x100) == CAPACITY / SECTOR && !vq_read(base, 0x104));
    CHECK(vq_read(base, 0x114) == PAGE);
    CHECK(vq_setup(base, 0, VQ_DEPTH, queue.desc, &queue.avail, &queue.used));
    CHECK(vq_ready(base));
    if (!cold) {
        CHECK(verify(base, offset, seed));
        for (unsigned i = 0; i < PAGE; ++i) page[i] = marker[i];
        CHECK(transfer(base, WRITE, offset));
        CHECK(transfer(base, FLUSH, 0));
    }
    CHECK(verify(base, offset, marker));
    print(cold ? "PASS cold read\n" : "PASS seed write flush read\n");
}
