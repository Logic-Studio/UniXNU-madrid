// SPDX-License-Identifier: BSD-2-Clause-Patent
// Diskless QEMU virt guest. PCI 00:04.0, two high-speed HID devices, no hubs.
// Poll xHCI completion events. DMA addresses equal guest physical addresses.
#include "virtio_guest.h"

enum { ECAM = 0x3f020000, BAR = 0x14000000, COUNT = 16, KEYBOARD = 0, TABLET = 1 };
enum { NORMAL = 1, SETUP = 2, DATA = 3, STATUS = 4, ENABLE = 9, ADDRESS = 11, CONFIGURE = 12,
       TRANSFER = 32, COMMAND = 33, PORT_CHANGE = 34, IOC = 1 << 5, IMMEDIATE = 1 << 6, IN = 1 << 16 };
struct trb { uint64_t pointer; uint32_t status, control; };
struct endpoint {
    _Alignas(64) struct trb control[32], interrupt[16];
    _Alignas(64) uint32_t input[33][8];
    _Alignas(64) volatile uint32_t output[32][8];
    _Alignas(64) volatile uint8_t data[128];
    unsigned slot, ctrl_index, report_index;
};
static struct endpoint hid[2];
static _Alignas(64) uint64_t contexts[3];
static _Alignas(64) struct trb commands[16], segment;
static _Alignas(64) volatile struct trb events[COUNT];
static uintptr_t op, doorbells, intr;
static unsigned next_command, received;

static void hex(const char *prefix, const volatile uint8_t *p, unsigned n) {
    print(prefix);
    const char *digits = "0123456789abcdef";
    for (unsigned i = 0; i < n; i++) {
        char pair[3] = {digits[p[i] >> 4], digits[p[i] & 15], 0};
        print(pair);
    }
    print("\n");
}

static void pointer(uintptr_t base, unsigned offset, uintptr_t value) {
    vq_write(base, offset, (uint32_t)value);
    vq_write(base, offset+4, value >> 32);
}

static int wait_bits(uintptr_t base, unsigned offset, unsigned mask, unsigned bits) {
    uint64_t deadline = vq_ticks() + vq_hz();
    while ((vq_read(base, offset) & mask) != bits)
        if (vq_ticks() >= deadline) return 0;
    return 1;
}

// A single command or TD is in flight. Validate its exact address, endpoint,
// completion code and slot. The event ring toggles cycle at each wrap.
static unsigned submit(unsigned slot, unsigned dci, struct trb *last) {
    vq_barrier();
    vq_write(doorbells, dci ? slot * 4 : 0, dci);
    uint64_t deadline = vq_ticks() + vq_hz()*5;
    for (;;) {
        const volatile struct trb *item = &events[received % COUNT];
        while ((item->control & 1) == ((received / COUNT) & 1))
            if (vq_ticks() >= deadline) return 0;
        vq_barrier();
        struct trb event = *item;
        ++received;
        pointer(intr, 0x18, (uintptr_t)&events[received % COUNT] | 8u);
        unsigned type = (event.control >> 10) & 63;
        if (type == PORT_CHANGE) continue;
        unsigned id = event.control >> 24;
        if (type != (dci ? TRANSFER : COMMAND) || event.pointer != (uintptr_t)last ||
            (event.status >> 24) != 1 || (dci && (event.status & 0xffffff)) ||
            (slot && slot != id) || ((event.control >> 16) & 31) != dci) {
            hex("FAIL event ", (const uint8_t *)&event, sizeof(event));
            return 0;
        }
        return id;
    }
}

static unsigned command(unsigned kind, unsigned slot, const void *input) {
    if (next_command >= 15) return 0;
    struct trb *t = &commands[next_command++];
    *t = (struct trb){(uintptr_t)input, 0, slot << 24 | kind << 10 | 1};
    return submit(slot, 0, t);
}

// The fixed set of control transfers fits without recycling a transfer TRB.
// Either a device-to-host read, or a no-data host-to-device request.
static int control(struct endpoint *ep, unsigned type, unsigned request, unsigned value, unsigned n) {
    if (n > sizeof(ep->data) || ep->ctrl_index > 28) return 0;
    uint64_t setup = type | request << 8 | value << 16 | (uint64_t)n << 48;
    ep->control[ep->ctrl_index++] = (struct trb){setup, 8,
        (n ? 3u << 16 : 0) | IMMEDIATE | SETUP << 10 | 1};
    if (n) {
        for (unsigned i = 0; i < n; ++i) ep->data[i] = 0;
        ep->control[ep->ctrl_index++] = (struct trb){(uintptr_t)ep->data, n, IN | DATA << 10 | 1};
    }
    struct trb *status = &ep->control[ep->ctrl_index++];
    *status = (struct trb){0, 0, (n ? 0 : IN) | STATUS << 10 | IOC | 1};
    return submit(ep->slot, 1, status) == ep->slot;
}

static int enumerate(struct endpoint *ep, unsigned port) {
    unsigned portsc = 0x400 + 0x10*(port-1);
    vq_write(op, portsc, (1u << 9) | (1u << 4)); // powered, reset
    if (!wait_bits(op, portsc, 0x13, 3)) return 0;
    unsigned speed = (vq_read(op, portsc) >> 10) & 15;
    if (speed != 3) return 0;
    ep->slot = command(ENABLE, 0, NULL);
    if (!ep->slot || ep->slot > 2 || contexts[ep->slot]) return 0;
    contexts[ep->slot] = (uintptr_t)ep->output;
    uint32_t *slot = ep->input[1], *zero = ep->input[2];
    ep->input[0][1] = 3; // add slot, control endpoint
    slot[0] = 1u << 27 | speed << 20;
    slot[1] = port << 16;
    zero[1] = 64u << 16 | 4u << 3 | 3u << 1;
    zero[2] = (uintptr_t)ep->control | 1;
    zero[4] = 8;
    if (!command(ADDRESS, ep->slot, ep->input) || (ep->output[0][3] >> 27) != 2) return 0;

    const volatile uint8_t *d = ep->data;
    if (!control(ep, 0x80, 6, 0x100, 18) || d[0] != 18 || d[1] != 1 || d[7] != 64) return 0;
    hex("DEVICE ", d, 18);
    if (!control(ep, 0x80, 6, 0x200, 34) || d[0] != 9 || d[1] != 2 || d[2] != 34 ||
        d[3] || d[4] != 1 || !d[5] || d[9] != 9 || d[10] != 4 || d[11] || d[13] != 1 ||
        d[14] != 3 || d[16] != (ep == &hid[KEYBOARD]) || d[18] != 9 || d[19] != 0x21 ||
        d[24] != 0x22 || d[26] || d[27] != 7 || d[28] != 5 || d[29] != 0x81 || d[30] != 3 ||
        d[31] != 8 || d[32] || !d[33] || d[33] > 16) return 0;
    hex("CONFIG ", d, 34);
    unsigned config = d[5], report_bytes = d[25], interval = d[33]-1;
    ep->input[0][1] = 9; // slot and endpoint 1 IN (DCI 3)
    slot[0] = 3u << 27 | speed << 20;
    uint32_t *in = ep->input[4];
    in[0] = interval << 16;
    in[1] = 8u << 16 | 7u << 3 | 3u << 1;
    in[2] = (uintptr_t)ep->interrupt | 1;
    in[4] = 8u << 16 | 8;
    if (!command(CONFIGURE, ep->slot, ep->input) || (ep->output[0][3] >> 27) != 3 ||
        !control(ep, 0, 9, config, 0) || !control(ep, 0x21, 10, 0, 0) ||
        !control(ep, 0x81, 6, 0x2200, report_bytes) || report_bytes < 6 ||
        d[0] != 5 || d[1] != 1 || d[2] != 9) return 0;
    hex("REPORT ", d, report_bytes);
    return 1;
}

static int read_report(struct endpoint *ep, unsigned size) {
    if (ep->report_index >= 15) return 0;
    for (unsigned i = 0; i < size; ++i) ep->data[i] = 0xff;
    struct trb *t = &ep->interrupt[ep->report_index++];
    *t = (struct trb){(uintptr_t)ep->data, size, NORMAL << 10 | IOC | 1};
    if (submit(ep->slot, 3, t) != ep->slot) return 0;
    hex(ep == &hid[KEYBOARD] ? "KBD " : "TAB ", ep->data, size);
    return 1;
}

static void probe(void) {
    CHECK(vq_read(ECAM, 0) == 0x000d1b36 && (vq_read(ECAM, 8) >> 8) == 0x0c0330);
    vq_write(ECAM, 0x10, BAR);
    vq_write(ECAM, 0x14, 0);
    *(volatile uint16_t *)(ECAM+4) = 6; // memory decoding and bus master DMA
    vq_barrier();
    CHECK((vq_read(ECAM, 0x10) & ~15u) == BAR && (vq_read(ECAM, 4) & 7) == 6);
    unsigned ports = vq_read(BAR, 4) >> 24;
    CHECK(ports >= 2 && ports <= 16 && (vq_read(BAR, 4) & 255) >= 2 && !(vq_read(BAR, 16) & 4));
    op = BAR + (vq_read(BAR, 0) & 255);
    doorbells = BAR + (vq_read(BAR, 20) & ~3u);
    intr = BAR + (vq_read(BAR, 24) & ~31u) + 0x20;
    CHECK(vq_read(op, 4) & 1);
    vq_write(op, 0, 2);
    CHECK(wait_bits(op, 0, 2, 0) && wait_bits(op, 4, 1u << 11, 0));
    vq_write(op, 0x38, 2);
    pointer(op, 0x30, (uintptr_t)contexts);
    pointer(op, 0x18, (uintptr_t)commands | 1);
    segment = (struct trb){(uintptr_t)events, COUNT, 0};
    vq_write(intr, 8, 1);
    pointer(intr, 0x18, (uintptr_t)events);
    pointer(intr, 0x10, (uintptr_t)&segment);
    vq_barrier();
    vq_write(op, 0, 1);
    CHECK(wait_bits(op, 4, 1, 0));
    print("xHCI 1b36:000d EL1 running\n");
    unsigned attached = 0;
    for (unsigned i = 0; i < ports; ++i) {
        if (!(vq_read(op, 0x400 + i*16) & 1)) continue;
        CHECK(attached < 2 && enumerate(&hid[attached], i+1));
        ++attached;
    }
    CHECK(attached == 2);
    print("USB HID ready\n");
    for (unsigned i = 0; i < 6; ++i) {
        CHECK(read_report(&hid[KEYBOARD], 8));
        CHECK(read_report(&hid[TABLET], 6));
    }
    CHECK(received > COUNT && !(vq_read(op, 4) & 4));
    vq_write(op, 0, 0);
    CHECK(wait_bits(op, 4, 1, 1));
    print("Madrid xHCI PASS\n");
}
