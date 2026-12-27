#pragma once
#include "MadridGlink.h"

// Test-only v1 transport. Intentionally unaligned, with nonzero padding.
// The eight bytes before the end force the first header to wrap.
struct GlinkFixture {
    MadridGlinkRx rx{};
    uint8_t desc[33]{}, ring[129]{};
    MadridGlinkSnapshot s{};
    uint8_t *fifo() { return ring+1; }
    static void store(uint8_t *to, uint32_t word) {
        for (unsigned i = 0; i < 4; ++i) to[i] = (uint8_t)(word >> (i*8));
    }
    bool arm(unsigned peer, uint64_t generation, uint8_t *buffer, size_t size) {
        auto pool = madrid_glink_pool(peer, peer+1, 0, size == 512 ? "adsp_apps" : "IPCRTR",
                                     size == 512 ? 10 : 7, size);
        if (!pool) return false;
        MadridGlinkGrant g{pool, 21, generation, 500, 0x306, 0x421};
        s = {21, 500, pool->peer, pool->client, 0, 478, 480, desc+1, fifo(), 32, 128};
        return madrid_glink_arm(&rx, &g, buffer, size);
    }
    void pointers(uint32_t tail, uint32_t head) {
        store(desc+9, tail);
        store(desc+13, head);
    }
    void frame(unsigned at, uint16_t command, const uint8_t *p, uint32_t bytes, uint32_t left) {
        uint8_t header[16];
        store(header, (0x421u << 16) | command);
        store(header+4, 0x306);
        store(header+8, bytes);
        store(header+12, left);
        for (unsigned i = 0; i < 128; ++i) fifo()[i] = 0xaa;
        for (unsigned i = 0; i < 16; ++i) fifo()[(at+i)%128] = header[i];
        for (unsigned i = 0; p && i < bytes; ++i) fifo()[(at+16+i)%128] = p[i];
        pointers(at, (at+16+((bytes+7)&~7u))%128);
    }
    MadridGlinkResult receive() { return madrid_glink_receive(&rx, &s); }
    bool split(const uint8_t *message, unsigned bytes) {
        if (!message || bytes <= 11 || bytes > 112) return false;
        frame(120, 9, message, 11, bytes-11);
        if (receive() != MADRID_GLINK_FRAGMENT || rx.next_tail != 24) return false;
        ++s.sequence;
        frame(24, 12, message+11, bytes-11, 0);
        return receive() == MADRID_GLINK_COMPLETE && rx.copied == bytes;
    }
};
