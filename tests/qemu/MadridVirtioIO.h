// SPDX-License-Identifier: BSD-2-Clause-Patent
// Bounded I/O on non-storage devices of the QEMU-only whole-LUN kernel.
// Nothing in this file is compiled into the Madrid phone archives.
#pragma once
#include "virtio_mmio.h"

namespace MadridIO {
enum : unsigned {
    Net = 1, Random = 4, Graphics = 16, Input = 18, Audio = 25,
    Page = 16384, Tx = 2048, Rx = 15360, Capacity = Rx - Tx
};

// One wired page per endpoint. Only its physical address is exposed to the device.
// Each of the four queues owns a distinct 512 byte region followed by I/O buffers.
static_assert(sizeof(vq_small) < 512, "split queue does not fit");
struct Endpoint {
    uintptr_t regs;
    uint64_t dma;
    uint8_t *memory;

    volatile vq_small *ring(unsigned n) const {
        return reinterpret_cast<volatile vq_small *>(memory + n*512);
    }
    bool open(unsigned queues, unsigned features = 0) const {
        if (!vq_negotiate(regs, features, 0) || !dma || !memory || queues > 4) return false;
        for (unsigned i = 0; i < queues; ++i) {
            uint64_t start = dma + i * 512;
            ring(i)->avail.flags = 1; // Poll only. Do not route unhandled DMA IRQs to XNU.
            if (!vq_setup_dma(regs, i, VQ_DEPTH, start, start + __builtin_offsetof(vq_small, avail),
                              start + __builtin_offsetof(vq_small, used))) return false;
        }
        return vq_ready(regs);
    }
    void post(unsigned queue, unsigned offset, unsigned bytes, bool receive) const {
        volatile vq_small *q = ring(queue);
        q->desc[0].address = dma + offset;
        q->desc[0].length = bytes;
        q->desc[0].flags = receive ? 2 : 0;
        vq_post(regs, queue, q, 0);
    }
    bool control(unsigned length, unsigned minimum, unsigned limit) const {
        if (length > Capacity || limit > Page - Rx) return false;
        volatile vq_small *q = ring(0);
        q->desc[0].address = dma + Tx;
        q->desc[0].length = length;
        q->desc[0].flags = 1;
        q->desc[0].next = 1;
        q->desc[1].address = dma + Rx;
        q->desc[1].length = limit;
        q->desc[1].flags = 2;
        vq_post(regs, 0, q, 0);
        return vq_complete(q, minimum, limit);
    }
    bool entropy() const {
        if (!open(1)) return false;
        post(0, Rx, 64, true);
        if (!vq_complete(ring(0), 64, 64)) return false;
        // Exercise the queue only. No bytes enter XNU's entropy pool or the report.
        unsigned changed = 0;
        volatile uint8_t *p = memory + Rx;
        for (unsigned i = 0; i < 64; ++i) {
            changed |= p[i];
            p[i] = 0;
        }
        return changed != 0;
    }
    bool sound() const {
        if (!open(4)) return false;
        uint32_t *query = reinterpret_cast<uint32_t *>(memory + Tx);
        query[0] = 0x100; query[1] = 0; query[2] = 1; query[3] = 32; // PCM_INFO, stream zero
        if (!control(16, 4, 36)) return false;
        unsigned size = ring(0)->used.ring[0].length;
        if (size != 4 && size != 36) return false;
        const volatile uint32_t *reply = reinterpret_cast<volatile uint32_t *>(memory + Rx);
        return reply[0] == 0x8000 && (reply[3] & (1U << 5)) && (reply[5] & (1U << 7)) &&
               !(reply[7] & 255) && ((reply[7] >> 8) & 255) <= 2 && ((reply[7] >> 16) & 255) >= 2;
    }
    bool network() const {
        static const uint8_t arp[] = {
            255,255,255,255,255,255, 0x52,0x54,0,0x24,0x44,6, 8,6,
            0,1,8,0,6,4,0,1, 0x52,0x54,0,0x24,0x44,6, 10,0,2,15,
            0,0,0,0,0,0, 10,0,2,2
        };
        if (!open(2, 1U << 5)) return false;
        const volatile uint8_t *mac = reinterpret_cast<volatile uint8_t *>(regs + 0x100);
        for (unsigned i = 0; i < 6; ++i) if (mac[i] != arp[6+i]) return false;
        for (unsigned i = 0; i < sizeof(arp); ++i) memory[Tx+12+i] = arp[i];
        constexpr unsigned netRx = Page - 2048;
        post(0, netRx, 2048, true);
        post(1, Tx, 72, false);
        if (!vq_complete(ring(1), 0, 0) || !vq_complete(ring(0), 54, 2048)) return false;
        const volatile uint8_t *p = memory + netRx + 12;
        for (unsigned i = 0; i < 6; ++i)
            if (p[i] != mac[i] || p[32+i] != mac[i] || p[6+i] != p[22+i]) return false;
        for (unsigned i = 0; i < 4; ++i)
            if (p[28+i] != arp[38+i] || p[38+i] != arp[28+i]) return false;
        return p[12] == 8 && p[13] == 6 && p[20] == 0 && p[21] == 2;
    }
    unsigned input() const {
        if (!open(2)) return 0;
        volatile uint8_t *cfg = reinterpret_cast<volatile uint8_t *>(regs + 0x100);
        cfg[0] = 2; cfg[1] = 0; // VIRTIO_INPUT_CFG_ID_SERIAL
        vq_barrier();
        if (cfg[2] != 4 && !(cfg[2] == 5 && cfg[12] == 0)) return 0;
        unsigned id = 0;
        if (cfg[8] == 'D' && cfg[9] == 'S' && cfg[10] == 'I' && (cfg[11] == '1' || cfg[11] == '2'))
            id = cfg[11] - '0';
        if (cfg[8] == 'k' && cfg[9] == 'e' && cfg[10] == 'y' && cfg[11] == 's') id = 3;
        if (!id) return 0;
        volatile vq_small *q = ring(0);
        for (unsigned n = 0; n < VQ_DEPTH; ++n) {
            q->desc[n].address = dma + Rx + 8*n;
            q->desc[n].length = 8;
            q->desc[n].flags = 2;
            vq_post(regs, 0, q, n);
        }
        return id;
    }
    bool received(unsigned id) const {
        volatile vq_small *q = ring(0);
        unsigned done = q->used.index;
        vq_barrier();
        if (done > VQ_DEPTH) return false;
        bool pressed = false;
        for (unsigned n = 0; n < done; ++n) {
            unsigned slot = q->used.ring[n].id;
            if (slot >= VQ_DEPTH || q->used.ring[n].length != 8) return false;
            const volatile uint32_t *event = reinterpret_cast<volatile uint32_t *>(memory+Rx+8*slot);
            // Only count the synthetic key/button and the terminating SYN_REPORT.
            if (event[0] == (1u | ((id == 3 ? 30u : 272u) << 16)) && event[1] == 1) pressed = true;
            if (event[0] == 0 && pressed) return true;
        }
        return false;
    }
    bool gpu(unsigned command, unsigned bytes) const {
        uint32_t *p = reinterpret_cast<uint32_t *>(memory + Tx);
        p[0] = command; p[1] = 1; p[2] = ring(0)->avail.index + 1;
        volatile uint32_t *out = reinterpret_cast<volatile uint32_t *>(memory + Rx);
        out[0] = 0;
        return control(bytes, 24, 24) && out[0] == 0x1100 && (out[1] & 1) && out[2] == p[2];
    }
    // The caller supplies a wired framebuffer and its physical segments at Tx+32.
    bool display(unsigned head, unsigned width, unsigned height, unsigned segments) const {
        unsigned id = head + 1;
        if (!segments || segments > (Capacity - 32)/16) return false;
        uint32_t *p = reinterpret_cast<uint32_t *>(memory + Tx + 24);
        const uint32_t low = p[2], high = p[3];
        p[0] = id; p[1] = 2; p[2] = width; p[3] = height;
        if (!gpu(0x101, 40)) return false;
        p[1] = segments; p[2] = low; p[3] = high;
        if (!gpu(0x106, 32 + 16 * segments)) return false;
        p[0] = 0; p[1] = 0; p[2] = width; p[3] = height;
        p[4] = 0; p[5] = 0; p[6] = id; p[7] = 0;
        if (!gpu(0x105, 56)) return false;
        p[4] = head; p[5] = id;
        if (!gpu(0x103, 48)) return false;
        p[4] = id; p[5] = 0;
        return gpu(0x104, 48);
    }
};
} // namespace MadridIO
