// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU virt, EL1. Two tablets or touchscreens feed the real Madrid HID encoder.
// No Goodix SPI transactions, IOKit, or physical devices.
#include "MadridHid.h"
#include "virtio_mmio.h"

enum { INPUT = 18, SLOTS = 64, KEYS = 3, EV_SYN = 0, EV_KEY = 1, EV_REL = 2, EV_ABS = 3 };
enum { REL_WHEEL = 8, BTN_LEFT = 272, BTN_TOUCH = 330, MT_SLOT = 47, MT_X = 53, MT_Y = 54,
       MT_TRACKING_ID = 57 };
enum { ID_SERIAL = 2, EV_BITS = 0x11, ABS_INFO = 0x12 };
struct event { uint16_t type, code; uint32_t value; };
struct input {
    _Alignas(16) struct { uint64_t address; uint32_t length; uint16_t flags, next; } desc[SLOTS];
    volatile struct { uint16_t flags, index, ring[SLOTS]; } avail;
    volatile struct { uint16_t flags, index; struct { uint32_t id, length; } ring[SLOTS]; } used;
    volatile struct event events[SLOTS];
    uintptr_t base;
    uint16_t consumed;
    unsigned id;
    bool multi;
    uint8_t slot;
    uint16_t active;
    struct { uint16_t xy[2], tracking; uint8_t axes; } fingers[MADRID_FINGERS];
    struct MadridHid hid;
};
static struct input ports[3];

#if defined(MADRID_GPU_INPUT)
extern int madrid_dual_scanout(void);
extern int madrid_touch_dot(unsigned connector, unsigned x, unsigned y);
#endif

void *memset(void *dest, int byte, size_t n) {
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dest)[i] = (uint8_t)byte;
    return dest;
}

void *memcpy(void *dest, const void *src, size_t n) {
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dest)[i] = ((const uint8_t *)src)[i];
    return dest;
}

static void emit(unsigned c) {
    volatile uint32_t *uart = (volatile uint32_t *)0x09000000;
    while (uart[6] & 32) {}
    uart[0] = c;
}

static void print(const char *text) {
    while (*text) emit(*text++);
}

static void hex(uint8_t value) {
    const char *digits = "0123456789abcdef";
    emit(digits[value >> 4]);
    emit(digits[value & 15]);
}

static bool packet(void *context, unsigned connector, uint64_t timestamp,
                   const uint8_t *bytes, size_t length) {
    struct input *p = context;
    if (p->id != connector || !timestamp || length != MADRID_HID_INPUT_BYTES) return false;
#if defined(MADRID_GPU_INPUT)
    // Draw the encoded HID positions, including contacts that remain down.
    // Do not acknowledge the packet on the serial port until scanout succeeds.
    if (bytes[length-1] > MADRID_FINGERS) return false;
    for (unsigned i = 0; i < bytes[length-1]; ++i) {
        const uint8_t *item = bytes + 1 + i * MADRID_HID_CONTACT_BYTES;
        unsigned x = item[2] | (item[3] << 8), y = item[4] | (item[5] << 8);
        if (item[0] && !madrid_touch_dot(connector, x, y)) return false;
    }
#endif
    print("DSI");
    emit('0' + connector);
    emit(' ');
    for (size_t i = 0; i < length; ++i) hex(bytes[i]);
    emit('\n');
    return true;
}

// Identify the console by its configured serial, independent of MMIO order.
static unsigned select_config(uintptr_t base, uint8_t select, uint8_t sub) {
    volatile uint8_t *cfg = (volatile uint8_t *)(base + 0x100);
    cfg[0] = select;
    cfg[1] = sub;
    vq_barrier();
    return cfg[2];
}

static bool advertises(uintptr_t base, uint8_t type, unsigned code) {
    const volatile uint8_t *bitmap = (const volatile uint8_t *)(base + 0x108);
    return select_config(base, EV_BITS, type) > code/8 && (bitmap[code/8] & (1u << (code%8)));
}

static bool bind_input(struct input *p, uintptr_t base) {
    if (!vq_negotiate(base, 0, 0)) return false;
    unsigned n = select_config(base, ID_SERIAL, 0);
    const volatile uint8_t *serial = (const volatile uint8_t *)(base + 0x108);
    if (n != 4 && !(n == 5 && !serial[4])) return false;
    p->base = base;
    if (serial[0] == 'k' && serial[1] == 'e' && serial[2] == 'y' && serial[3] == 's') {
        p->id = KEYS;
        if (!advertises(base, EV_KEY, 30)) return false;
    } else {
        if (serial[0] != 'D' || serial[1] != 'S' || serial[2] != 'I' ||
            (serial[3] != '1' && serial[3] != '2')) return false;
        p->id = serial[3] - '0';
        p->multi = advertises(base, EV_ABS, MT_SLOT);
        if (!advertises(base, EV_KEY, p->multi ? BTN_TOUCH : BTN_LEFT)) return false;
        if (p->multi && (!advertises(base, EV_ABS, MT_TRACKING_ID) ||
            select_config(base, ABS_INFO, MT_SLOT) < 20 || vq_read(base, 0x108) != 0 ||
            vq_read(base, 0x10c) < MADRID_FINGERS - 1)) return false;
        for (unsigned axis = p->multi ? MT_X : 0; axis <= (p->multi ? MT_Y : 1); ++axis)
            if (!advertises(base, EV_ABS, axis) || select_config(base, ABS_INFO, axis) < 20 ||
                vq_read(base, 0x108) != 0 || vq_read(base, 0x10c) != 32767) return false;
        const struct MadridPanel *panel = madrid_panel(p->id);
        if (!panel) return false;
        // Virtual binding only. No SPI provider is installed on this stream.
        struct MadridGoodix link = { .connector = p->id, .address = 1, .width = panel->x_count,
            .height = panel->y_count, .rotation = p->id == MADRID_DSI1 ? MADRID_NATIVE : MADRID_CW };
        if (!madrid_hid_open(&p->hid, &link, panel->physical_width, panel->physical_height, packet, p))
            return false;
    }
    for (unsigned i = 0; i < SLOTS; ++i) {
        p->desc[i].address = (uintptr_t)&p->events[i];
        p->desc[i].length = sizeof(struct event);
        p->desc[i].flags = 2; // VIRTQ_DESC_F_WRITE
        p->avail.ring[i] = i;
    }
    p->avail.index = SLOTS;
    if (!vq_setup(base, 0, SLOTS, p->desc, &p->avail, &p->used) || !vq_ready(base)) return false;
    vq_write(base, 0x50, 0);
    return true;
}

static bool report(struct input *p) {
    const struct MadridGoodix *link = &p->hid.link;
    const struct MadridPanel *panel = madrid_panel(p->id);
    struct MadridContacts contacts = { .connector = p->id, .timestamp = link->last_timestamp + 1,
        .active = p->active, .pressed = p->active & ~link->active, .released = link->active & ~p->active };
    for (unsigned i = 0; i < MADRID_FINGERS; ++i) {
        if (!(p->active & (1u << i))) continue;
        if (p->fingers[i].axes != 3) return false;
        // QMP gives screen coordinates. Express the rear sample on the rotated
        // 976x596 sensor grid before passing it through the board transform.
        unsigned x = (unsigned)p->fingers[i].xy[0] * panel->width / 32768;
        unsigned y = (unsigned)p->fingers[i].xy[1] * panel->height / 32768;
        unsigned sx = p->id == MADRID_DSI1 ? x : y;
        unsigned sy = p->id == MADRID_DSI1 ? y : panel->width - 1 - x;
        if (!madrid_touch(p->id, panel->chip, link->rotation, sx, sy, &contacts.points[i].position))
            return false;
    }
    return madrid_hid_send(&p->hid, &contacts);
}

static bool track(struct input *p, uint32_t value) {
    unsigned mask = 1u << p->slot;
    if (value == UINT32_MAX) {
        if (!(p->active & mask)) return false;
        p->active &= ~mask;
        p->fingers[p->slot].axes = 0;
        return true;
    }
    if (value > UINT16_MAX) return false;
    if (p->active & mask) return p->fingers[p->slot].tracking == value;
    for (unsigned i = 0; i < MADRID_FINGERS; ++i)
        if ((p->active & (1u << i)) && p->fingers[i].tracking == value) return false;
    p->active |= mask;
    p->fingers[p->slot].tracking = value;
    return true;
}

static bool consume(struct input *p, struct event event) {
    if (p->id == KEYS) {
        if (event.type == EV_SYN) return !event.code && !event.value;
        if (event.type != EV_KEY || event.value > 2) return false;
        print("KEY ");
        hex(event.code >> 8);
        hex(event.code);
        emit(' ');
        hex(event.value);
        emit('\n');
        return true;
    }
    if (event.type == EV_SYN) {
        if (event.code || event.value) return false;
        // SDL can deliver a button before the first motion on window focus.
        if (!p->multi && p->fingers[0].axes != 3) return true;
        return report(p);
    }
    // Pointer wheels and auxiliary buttons do not start touch contacts.
    if (!p->multi && event.type == EV_REL && event.code == REL_WHEEL) return true;
    if (event.type == EV_KEY && event.value <= 1) {
        if (p->multi) return event.code == BTN_TOUCH; // slots carry the full per-finger state
        if (event.code == BTN_LEFT) p->active = event.value;
        return true;
    }
    if (event.type != EV_ABS) return false;
    unsigned axis = event.code;
    if (p->multi) {
        if (event.code == MT_SLOT) {
            if (event.value >= MADRID_FINGERS) return false;
            p->slot = event.value;
            return true;
        }
        if (event.code == MT_TRACKING_ID) return track(p, event.value);
        if (!(p->active & (1u << p->slot))) return false;
        axis -= MT_X;
    }
    if (axis > 1 || event.value > 32767) return false;
    p->fingers[p->slot].xy[axis] = event.value;
    p->fingers[p->slot].axes |= 1u << axis;
    return true;
}

static bool poll_input(struct input *p) {
    uint16_t pending = p->used.index - p->consumed;
    if (!pending) return true;
    if (pending > SLOTS) return false;
    vq_barrier();
    uint64_t seen = 0;
    for (unsigned n = 0; n < pending; ++n) {
        unsigned slot = p->consumed++ % SLOTS;
        unsigned id = p->used.ring[slot].id;
        if (id >= SLOTS || (seen & (1ULL << id)) || p->used.ring[slot].length != sizeof(struct event))
            return false;
        seen |= 1ULL << id;
        if (!consume(p, p->events[id])) return false;
        p->avail.ring[slot] = id;
    }
    vq_barrier();
    p->avail.index += pending;
    vq_barrier();
    vq_write(p->base, 0x50, 0);
    vq_write(p->base, 0x64, vq_read(p->base, 0x60));
    return true;
}

__attribute__((used, noreturn)) void entry(void) {
    unsigned el, ids = 0;
    __asm__ volatile("mrs %x0, CurrentEL" : "=r"(el));
    if (el != 4 || vq_find(INPUT, 3)) goto failure;
#if defined(MADRID_GPU_INPUT)
    if (!madrid_dual_scanout()) goto failure;
#endif
    for (unsigned i = 0; i < 3; ++i) {
        if (!bind_input(&ports[i], vq_find(INPUT, i))) goto failure;
        ids |= 1u << ports[i].id;
    }
    if (ids != 14) goto failure;
    print("INPUT EL1 DSI1 DSI2 keys ready\n");
    for (;;)
        for (unsigned i = 0; i < 3; ++i)
            if (!poll_input(&ports[i])) goto failure;
failure:
    print("FAIL input\n");
    for (;;) __asm__ volatile("wfi");
}

__attribute__((naked, noreturn)) void _start(void) {
    __asm__ volatile("msr daifset, #0xf\nmov x0, #0x4f000000\nmov sp, x0\nb entry");
}
