// SPDX-License-Identifier: BSD-2-Clause-Patent
// Development-only VirtIO endpoint discovery and bounded boot I/O.
// The devices have no relationship to the phone's secure boot or root selection.
#pragma once
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <kern/task.h>
#include "MadridVirtioIO.h"

extern "C" {
volatile uint32_t madrid_qemu_io_seen;
volatile uint32_t madrid_qemu_io_ready;
volatile uint32_t madrid_qemu_io_inputs;
volatile uint32_t madrid_qemu_io_received;
volatile uint32_t madrid_qemu_io_frames;
volatile uint32_t madrid_qemu_io_failed;
}

namespace MadridIO {
// Persistent kernel-owned mappings, one per virtual endpoint, never reused across devices.
struct Service {
    Endpoint io;
    IOMemoryMap *map;
    IOBufferMemoryDescriptor *page;
    IOBufferMemoryDescriptor *surface[2];
};

static Service devices[7];
static Endpoint *inputs[3];
static unsigned nextDevice;

static bool scanout(Service &s, unsigned head, unsigned width, unsigned height)
{
    const unsigned bytes = width * height * 4;
    auto *frame = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
        static_cast<IOOptionBits>(kIODirectionInOut), bytes, Page);
    if (!frame) return false;
    s.surface[head] = frame;
    auto *pixels = static_cast<uint32_t *>(frame->getBytesNoCopy());
    if (!pixels) return false;
    // A registration pattern, not an iOS surface. Two distinct 32-bit native-size scanouts.
    for (unsigned y = 0; y < height; ++y) {
        for (unsigned x = 0; x < width; ++x) {
            bool edge = !x || !y || x == width-1 || y == height-1;
            pixels[y*width+x] = edge ? 0xffffffU : ((x / 64 + y / 64) & 1) ?
                (head ? 0xffbb54U : 0x45ecd5U) : 0x0a1522U;
        }
    }
    // Request one scatter/gather entry per contiguous extent, never per 4 KiB GPU page.
    auto *segments = reinterpret_cast<uint32_t *>(s.io.memory + Tx + 32);
    unsigned count = 0;
    for (unsigned offset = 0; offset < bytes; ++count) {
        if (count >= (Capacity - 32)/16) return false;
        IOByteCount length = 0;
        uint64_t physical = frame->getPhysicalSegment(offset, &length);
        if (!physical || !length) return false;
        unsigned part = length > bytes-offset ? bytes-offset : static_cast<unsigned>(length);
        segments[count*4] = static_cast<uint32_t>(physical);
        segments[count*4+1] = static_cast<uint32_t>(physical >> 32);
        segments[count*4+2] = part;
        segments[count*4+3] = 0;
        offset += part;
    }
    return s.io.display(head, width, height, count);
}

static bool activate(Service &s, unsigned kind)
{
    auto *page = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
        static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous),
        Page, Page);
    if (!page) return false;
    s.page = page;
    IOByteCount length = 0;
    s.io.dma = page->getPhysicalSegment(0, &length);
    s.io.memory = static_cast<uint8_t *>(page->getBytesNoCopy());
    if (!s.io.memory || !s.io.dma || length < Page) return false;
    bzero(s.io.memory, Page);
    switch (kind) {
    case Net: return s.io.network();
    case Random: return s.io.entropy();
    case Audio: return s.io.sound();
    case Graphics:
        if (!s.io.open(1) || vq_read(s.io.regs, 0x108) != 2) return false;
        if (!scanout(s, 0, 1208, 2624)) return false;
        madrid_qemu_io_frames = 1;
        if (!scanout(s, 1, 596, 976)) return false;
        madrid_qemu_io_frames = 2;
        return true;
    case Input: {
        unsigned id = s.io.input();
        if (!id || inputs[id-1]) return false;
        inputs[id-1] = &s.io;
        madrid_qemu_io_inputs = madrid_qemu_io_inputs | (1U << (id-1));
        return true;
    }
    default: return false;
    }
}

static void probe(IOService *nub)
{
    if (nextDevice >= sizeof(devices)/sizeof(devices[0])) return;
    auto *map = nub->mapDeviceMemoryWithIndex(0, kIOMapAnywhere | kIOMapInhibitCache);
    if (!map) return;
    uintptr_t base = static_cast<uintptr_t>(map->getVirtualAddress());
    unsigned kind = base && map->getLength() >= 0x200 && vq_read(base, 0) == 0x74726976 &&
                    vq_read(base, 4) == 2 ? vq_read(base, 8) : 0;
    if ((kind != Net && kind != Random && kind != Graphics && kind != Input && kind != Audio) ||
        vq_read(base, 0x70) != 0) {
        map->release();
        return;
    }
    Service &service = devices[nextDevice++];
    service.map = map;
    service.io.regs = base;
    madrid_qemu_io_seen = nextDevice;
    if (activate(service, kind)) {
        madrid_qemu_io_ready = madrid_qemu_io_ready | (1U << kind);
    } else {
        madrid_qemu_io_failed = madrid_qemu_io_failed | (1U << kind);
        // Do not free DMA buffers until the device has acknowledged reset.
        vq_write(base, 0x70, 0);
        if (!vq_read(base, 0x70)) {
            OSSafeReleaseNULL(service.page);
            OSSafeReleaseNULL(service.surface[0]);
            OSSafeReleaseNULL(service.surface[1]);
            OSSafeReleaseNULL(service.map);
        }
    }
}

static void observeInput()
{
    if (madrid_qemu_io_inputs != 7) return;
    // Give the isolated QMP test a finite opportunity to post a complete event.
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        uint32_t mask = 0;
        for (unsigned i = 0; i < 3; ++i)
            if (inputs[i]->received(i+1)) mask |= 1U << i;
        madrid_qemu_io_received = mask;
        if (mask == 7) return;
        IOSleep(10);
    }
}
} // namespace MadridIO
