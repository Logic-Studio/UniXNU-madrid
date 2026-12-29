// SPDX-License-Identifier: BSD-2-Clause-Patent
// VirtIO 2D scanouts for the EL1 input guest. Neither the phone nor XNU links this file.
#include "chart.h"
#include "virtio_mmio.h"

enum { GPU = 16, CREATE_2D = 0x101, SET_SCANOUT = 0x103, FLUSH = 0x104,
       TRANSFER = 0x105, ATTACH = 0x106, OK = 0x1100, B8G8R8X8 = 2 };
// The 24-byte VirtIO GPU control header is followed by at most 32 bytes of arguments.
struct packet { uint32_t type, flags; uint64_t fence; uint32_t context, ring, words[8]; };
_Static_assert(sizeof(struct packet) == 56, "GPU control ABI");
static volatile struct vq_small control;
static volatile struct packet request, response;
static uintptr_t gpu;

static int submit(unsigned type, unsigned words) {
    uint16_t index = control.avail.index;
    request.type = type;
    request.flags = 1; // VIRTIO_GPU_FLAG_FENCE
    request.fence = index + 1;
    response.type = 0;
    control.desc[0].address = (uintptr_t)&request;
    control.desc[0].length = 24 + words * 4;
    control.desc[0].flags = 1;
    control.desc[0].next = 1;
    control.desc[1].address = (uintptr_t)&response;
    control.desc[1].length = 24;
    control.desc[1].flags = 2;
    vq_post(gpu, 0, &control, 0);
    if (!vq_complete(&control, 24, 24)) return 0;
    vq_write(gpu, 0x64, vq_read(gpu, 0x60));
    return response.type == OK && (response.flags & 1) && response.fence == request.fence;
}

static int panel(unsigned head, uintptr_t addr, unsigned w, unsigned h) {
    const unsigned id = head + 1;
    uint32_t *canvas = (uint32_t *)addr;
    for (unsigned y = 0; y < h; ++y)
        if (!madrid_chart_row(canvas + w * y, w, h, y)) return 0;
    volatile uint32_t *p = request.words;
    p[0] = id; p[1] = B8G8R8X8; p[2] = w; p[3] = h;
    if (!submit(CREATE_2D, 4)) return 0;
    p[0] = id; p[1] = 1; p[2] = (uint32_t)addr; p[3] = addr >> 32;
    p[4] = w * h * 4; p[5] = 0;
    if (!submit(ATTACH, 6)) return 0;
    // The same full-frame rectangle is used for the copy, scanout and flush.
    p[0] = 0; p[1] = 0; p[2] = w; p[3] = h;
    p[4] = 0; p[5] = 0; p[6] = id; p[7] = 0;
    if (!submit(TRANSFER, 8)) return 0;
    p[4] = head; p[5] = id;
    if (!submit(SET_SCANOUT, 6)) return 0;
    p[4] = id; p[5] = 0;
    return submit(FLUSH, 6);
}

int madrid_dual_scanout(void) {
    // Separate 16 MiB slots in the test VM's 256 MiB RAM, clear of the ELF and stack.
    gpu = vq_find(GPU, 0);
    return vq_negotiate(gpu, 0, 0) && vq_read(gpu, 0x108) == 2 &&
           vq_setup(gpu, 0, VQ_DEPTH, control.desc, &control.avail, &control.used) &&
           vq_ready(gpu) && panel(0, 0x42000000, 1208, 2624) && panel(1, 0x43000000, 596, 976);
}

// Transfer just the clipped 11x11 area. Offset is in bytes in the source
// buffer, while the rectangle is in pixels on the selected scanout.
int madrid_touch_dot(unsigned connector, unsigned x, unsigned y) {
    if (connector != 1 && connector != 2) return 0;
    unsigned w = connector == 1 ? 1208 : 596, h = connector == 1 ? 2624 : 976;
    if (x >= w || y >= h) return 0;
    uint32_t *canvas = (uint32_t *)(uintptr_t)(connector == 1 ? 0x42000000 : 0x43000000);
    unsigned left = x > 5 ? x - 5 : 0, top = y > 5 ? y - 5 : 0;
    unsigned right = x + 6 < w ? x + 6 : w, bottom = y + 6 < h ? y + 6 : h;
    for (unsigned j = top; j < bottom; ++j)
        for (unsigned i = left; i < right; ++i)
            canvas[j * w + i] = 0xff3864;
    volatile uint32_t *p = request.words;
    p[0] = left; p[1] = top; p[2] = right - left; p[3] = bottom - top;
    p[4] = 4 * (top * w + left); p[5] = 0; p[6] = connector; p[7] = 0;
    if (!submit(TRANSFER, 8)) return 0;
    p[4] = connector; p[5] = 0;
    return submit(FLUSH, 6);
}
