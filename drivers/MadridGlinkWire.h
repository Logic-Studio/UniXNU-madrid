// Common native v1 SMEM wire helpers. All cursors are byte offsets.
#pragma once
#include "MadridGlink.h"

enum {
    DESCRIPTOR = 478, TX_FIFO = 479, RX_FIFO = 480, DESCRIPTOR_BYTES = 32,
    DATA = 9, CONTINUATION = 12, HEADER = 16, ALIGNMENT = 8
};

static bool separate(const void *one, size_t n, const void *two, size_t m)
{
    const uintptr_t a = (uintptr_t)one, b = (uintptr_t)two;
    return a && b && n <= UINTPTR_MAX-a && m <= UINTPTR_MAX-b && (a+n <= b || b+m <= a);
}

static uint16_t little16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (uint16_t)p[1] << 8);
}

static uint32_t little32(const uint8_t *p)
{
    return little16(p) | (uint32_t)little16(p+2) << 16;
}

// Called only for lengths strictly smaller than the FIFO. Avoid overflowing
// a 32-bit offset when the record is split across the end of a long ring.
static uint32_t advance(uint32_t offset, uint32_t count, uint32_t bytes)
{
    const uint32_t end = bytes - offset;
    return count < end ? offset + count : count - end;
}
