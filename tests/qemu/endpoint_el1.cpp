// SPDX-License-Identifier: BSD-2-Clause-Patent
// Exercise the XNU probe's actual C++ transport with identity-mapped EL1 test memory.
#include "MadridVirtioIO.h"
extern "C" {
#include "virtio_guest.h"
}

using namespace MadridIO;
alignas(Page) static uint8_t pages[7][Page];
alignas(Page) static uint32_t front[1208*2624], rear[596*976];
static Endpoint ports[7];
static Endpoint *inputs[3];

static bool scanout(Endpoint &gpu, unsigned head, uint32_t *pixels, unsigned width, unsigned height) {
    for (unsigned y = 0; y < height; ++y) {
        for (unsigned x = 0; x < width; ++x) {
            bool edge = !x || !y || x == width-1 || y == height-1;
            pixels[y*width+x] = edge ? 0xffffffU : ((x/64 + y/64) & 1) ?
                (head ? 0xffbb54U : 0x45ecd5U) : 0x0a1522U;
        }
    }
    // Force the worst case of a 16 KiB page per segment, including a short tail.
    const unsigned bytes = width*height*4, count = (bytes + Page - 1)/Page;
    if (count > (Capacity - 32)/16) return false;
    auto *segments = reinterpret_cast<uint32_t *>(gpu.memory + Tx + 32);
    for (unsigned i = 0; i < count; ++i) {
        uintptr_t address = reinterpret_cast<uintptr_t>(pixels) + i*Page;
        unsigned left = bytes - i*Page;
        segments[4*i] = static_cast<uint32_t>(address);
        segments[4*i+1] = static_cast<uint32_t>(address >> 32);
        segments[4*i+2] = left < Page ? left : Page;
        segments[4*i+3] = 0;
    }
    return gpu.display(head, width, height, count);
}

static void probe(void) {
    constexpr unsigned kinds[] = {Net, Random, Audio, Graphics, Input, Input, Input};
    for (unsigned i = 0; i < 7; ++i) {
        uintptr_t base = vq_find(kinds[i], i >= 4 ? i - 4 : 0);
        CHECK(base && !vq_read(base, 0x70));
        ports[i] = {base, reinterpret_cast<uintptr_t>(pages[i]), pages[i]};
    }
    CHECK(ports[0].network());
    CHECK(ports[1].entropy());
    for (unsigned i = 0; i < 64; ++i) CHECK(!pages[1][Rx+i]);
    CHECK(ports[2].sound());
    auto &gpu = ports[3];
    CHECK(gpu.open(1) && vq_read(gpu.regs, 0x108) == 2);
    CHECK(scanout(gpu, 0, front, 1208, 2624));
    CHECK(scanout(gpu, 1, rear, 596, 976));
    for (unsigned i = 4; i < 7; ++i) {
        unsigned id = ports[i].input();
        CHECK(id && id <= 3 && !inputs[id-1]);
        inputs[id-1] = &ports[i];
        CHECK(!ports[i].received(id));
    }
    print("Endpoints ready\n");
    const uint64_t until = vq_ticks() + 10*vq_hz();
    for (unsigned i = 0; i < 3; ++i) {
        while (!inputs[i]->received(i+1)) CHECK(vq_ticks() < until);
        print(i == 0 ? "DSI1 SYN\n" : i == 1 ? "DSI2 SYN\n" : "KEY SYN\n");
    }
    for (const auto &port : ports) CHECK(vq_read(port.regs, 0x70) == 15);
    print("Madrid endpoints PASS\n");
    for (;;) __asm__ volatile("wfi");
}
