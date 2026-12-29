// SPDX-License-Identifier: BSD-2-Clause-Patent
// Independent EL1 probe of the virtio-net transport on QEMU virt.
// Only ARP is sent to QEMU's private IPv4 gateway. No IP payload is transmitted.
#include "virtio_guest.h"

enum { RX = 0, TX = 1, HEADER = 12, ROUNDS = VQ_DEPTH + 2 };
static volatile struct vq_small queues[2];
static volatile uint8_t received[2048];
static uint8_t request[HEADER + 60] = {
    [HEADER] = 255, 255, 255, 255, 255, 255, 0x52, 0x54, 0, 0x24, 0x44, 6, 8, 6,
    0, 1, 8, 0, 6, 4, 0, 1, 0x52, 0x54, 0, 0x24, 0x44, 6,
    10, 0, 2, 15, 0, 0, 0, 0, 0, 0, 10, 0, 2, 2
};

// Only one packet is outstanding per queue. Recycle the DMA buffer only
// after both completions, and exercise ring wrap in both directions.
static void submit(uintptr_t dev, unsigned kind, unsigned n, uintptr_t addr, unsigned len) {
    volatile struct vq_small *q = &queues[kind];
    unsigned slot = n % VQ_DEPTH;
    q->desc[slot].address = addr;
    q->desc[slot].length = len;
    q->desc[slot].flags = kind == RX ? 2 : 0;
    vq_post(dev, kind, q, slot);
}

static int equal(const volatile uint8_t *a, const volatile uint8_t *b, unsigned n) {
    for (unsigned i = 0; i < n; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

static void probe(void) {
    uintptr_t dev = vq_find(1, 0);
    CHECK(dev && !vq_find(1, 1));
    CHECK(vq_negotiate(dev, 1u << 5, 0)); // MAC, no checksum or segmentation offload
    uint8_t *out = request + HEADER;
    CHECK(equal((volatile uint8_t *)(dev + 0x100), out + 6, 6));
    for (unsigned i = 0; i < 2; ++i) {
        volatile struct vq_small *q = &queues[i];
        CHECK(vq_setup(dev, i, VQ_DEPTH, q->desc, &q->avail, &q->used));
    }
    CHECK(vq_ready(dev));
    for (unsigned n = 0; n < ROUNDS; ++n) {
        // A different local address makes a stale response distinguishable.
        out[31] = 15 + n;
        submit(dev, RX, n, (uintptr_t)received, sizeof(received));
        submit(dev, TX, n, (uintptr_t)request, sizeof(request));
        CHECK(vq_complete(&queues[TX], 0, 0));
        CHECK(vq_complete(&queues[RX], HEADER + 42, sizeof(received)));
        const volatile uint8_t *in = received + HEADER;
        CHECK(equal(in, out + 6, 6) && equal(in + 6, in + 22, 6));
        CHECK(equal(in + 12, out + 12, 9) && in[21] == 2);
        CHECK(equal(in + 28, out + 38, 4) && equal(in + 32, out + 22, 10));
        vq_write(dev, 0x64, vq_read(dev, 0x60));
        print("ARP reply\n");
    }
    CHECK(vq_read(dev, 0x70) == 15);
    vq_write(dev, 0x70, 0);
    print("Madrid VirtIO net PASS\n");
}
