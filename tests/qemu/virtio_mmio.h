// SPDX-License-Identifier: BSD-2-Clause-Patent
// Modern QEMU virt MMIO. Freestanding guests use identity DMA, XNU supplies physical segments.
#ifndef MADRID_QEMU_VIRTIO_MMIO_H
#define MADRID_QEMU_VIRTIO_MMIO_H

#if !defined(MADRID_KERNEL)
#include <stdint.h>
#endif

static inline void vq_barrier(void) {
    __asm__ volatile("dmb osh" ::: "memory");
}

static inline uint32_t vq_read(uintptr_t base, unsigned offset) {
    return *(volatile uint32_t *)(base + offset);
}

static inline void vq_write(uintptr_t base, unsigned offset, uint32_t value) {
    *(volatile uint32_t *)(base + offset) = value;
    __asm__ volatile("dsb oshst" ::: "memory");
}

static inline void vq_address(uintptr_t base, unsigned offset, uint64_t p) {
    vq_write(base, offset, (uint32_t)p);
    vq_write(base, offset + 4, (uint32_t)(p >> 32));
}

#if !defined(MADRID_KERNEL)
// Device ordering on the MMIO bus changes when additional peripherals attach.
static inline uintptr_t vq_find(unsigned device_id, unsigned ordinal) {
    for (uintptr_t p = 0x0a000000; p < 0x0a004000; p += 0x200) {
        if (vq_read(p, 0) == 0x74726976 && vq_read(p, 4) == 2 &&
            vq_read(p, 8) == device_id && ordinal-- == 0)
            return p;
    }
    return 0;
}

#endif

// Accept exactly the requested features plus VIRTIO_F_VERSION_1.
static inline int vq_negotiate(uintptr_t base, uint32_t low, uint32_t high) {
    if (!base) return 0;
    vq_write(base, 0x70, 0);
    for (unsigned i = 0; vq_read(base, 0x70); ++i)
        if (i >= 100000) return 0;
    vq_write(base, 0x70, 1); // ACKNOWLEDGE
    vq_write(base, 0x70, 3); // DRIVER
    for (unsigned page = 0; page < 2; ++page) {
        uint32_t mask = page ? (high | 1u) : low;
        vq_write(base, 0x14, page);
        if ((vq_read(base, 0x10) & mask) != mask) return 0;
        vq_write(base, 0x24, page);
        vq_write(base, 0x20, mask);
    }
    vq_write(base, 0x70, 11); // FEATURES_OK
    return vq_read(base, 0x70) == 11;
}

// Modern split virtqueue. The caller supplies zeroed, aligned DMA storage.
static inline int vq_setup_dma(uintptr_t base, unsigned queue, unsigned size,
                               uint64_t desc, uint64_t avail, uint64_t used) {
    if (!size || size > 32768 || (size & (size - 1)) ||
        !desc || !avail || !used || (desc & 15) ||
        (avail & 1) || (used & 3)) return 0;
    vq_write(base, 0x30, queue);
    if (vq_read(base, 0x44) || vq_read(base, 0x34) < size) return 0;
    vq_write(base, 0x38, size);
    vq_address(base, 0x80, desc);
    vq_address(base, 0x90, avail);
    vq_address(base, 0xa0, used);
    vq_barrier();
    vq_write(base, 0x44, 1);
    return vq_read(base, 0x44) == 1;
}

#if !defined(MADRID_KERNEL)
static inline int vq_setup(uintptr_t base, unsigned queue, unsigned size,
                           const volatile void *desc, const volatile void *avail,
                           const volatile void *used) {
    return vq_setup_dma(base, queue, size, (uintptr_t)desc, (uintptr_t)avail, (uintptr_t)used);
}
#endif

static inline int vq_ready(uintptr_t base) {
    vq_write(base, 0x70, 15); // DRIVER_OK
    return vq_read(base, 0x70) == 15;
}

// A small split queue with at most one descriptor chain outstanding.
// Network and audio probes post more than eight chains to exercise ring wrap.
enum { VQ_DEPTH = 8 };
struct vq_small {
    struct {
        uint64_t address;
        uint32_t length;
        uint16_t flags, next;
    } desc[VQ_DEPTH] __attribute__((aligned(16)));
    struct { uint16_t flags, index, ring[VQ_DEPTH], unused; } avail;
    struct {
        uint16_t flags, index;
        struct { uint32_t id, length; } ring[VQ_DEPTH];
        uint16_t unused;
    } used;
};

static inline void vq_post(uintptr_t base, unsigned queue, volatile struct vq_small *q, unsigned head) {
    uint16_t index = q->avail.index;
    q->avail.ring[index % VQ_DEPTH] = head;
    vq_barrier();
    q->avail.index = index + 1;
    vq_barrier();
    vq_write(base, 0x50, queue);
}

static inline uint64_t vq_ticks(void) {
    uint64_t now;
    __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(now));
    return now;
}

static inline uint64_t vq_hz(void) {
    uint64_t hz;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(hz));
    return hz;
}

static inline int vq_complete(volatile struct vq_small *q, unsigned min_bytes, unsigned max_bytes) {
    uint64_t deadline = vq_ticks() + vq_hz();
    uint16_t index = q->avail.index;
    uint16_t previous = index - 1;
    while (q->used.index == previous)
        if (vq_ticks() >= deadline) return 0;
    vq_barrier();
    unsigned slot = previous % VQ_DEPTH;
    if (q->used.index != index || q->used.ring[slot].id != q->avail.ring[slot]) return 0;
    unsigned length = q->used.ring[slot].length;
    return length >= min_bytes && length <= max_bytes;
}

#endif
