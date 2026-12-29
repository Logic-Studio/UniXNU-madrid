// SPDX-License-Identifier: BSD-2-Clause-Patent
// Synthetic NV12 source from QEMU fw_cfg. No host camera, physical I2C,
// active SMMU, flash, encoder or XNU. The preview runs on the guest CPU.
#include "MadridCamera.h"
#include "MadridVideo.h"

__asm__(".section .text.entry,\"ax\"\n.global _start\n_start:\n"
        "msr daifset, #15\nldr x1, =0x40800000\nmov sp, x1\nbl run\n"
        "movz x0, #8\nmovk x0, #0x8400, lsl #16\nhvc #0\n1: wfi\nb 1b\n"
        ".ltorg\n.previous");

enum { WIDTH = 128, HEIGHT = 128, PAGE = 16384, FRAME = PAGE + PAGE / 2,
       SLOTS = 4, FRAMES = 2, UART = 0x09000000, FW = 0x09020000 };
#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)

void *memset(void *dest, int value, size_t n)
{
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dest)[i] = (uint8_t)value;
    return dest;
}

void *memcpy(void *dest, const void *src, size_t n)
{
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dest)[i] = ((const uint8_t *)src)[i];
    return dest;
}

static void emit(uint8_t c)
{
    volatile uint32_t *uart = (volatile uint32_t *)UART;
    while (uart[6] & 32) {}
    *uart = c;
}

static void word(uint32_t n)
{
    for (unsigned i = 0; i < 4; ++i) emit(n >> (8*i));
}

static void read_bytes(void *dst, unsigned length)
{
    uint8_t *bytes = dst;
    for (unsigned i = 0; i < length; ++i) bytes[i] = *(volatile uint8_t *)FW;
}

// QEMU virt MMIO uses a big-endian selector and a byte stream. Look up
// the file by name, since other firmware data can change its selector.
static bool select_input(uint32_t size)
{
    static const char name[] = "opt/madrid/camera";
    volatile uint16_t *select = (volatile uint16_t *)(FW + 8);
    *select = __builtin_bswap16(0x19);
    uint32_t count;
    read_bytes(&count, sizeof(count));
    count = __builtin_bswap32(count);
    if (count > 512) return false;
    for (unsigned i = 0; i < count; ++i) {
        struct { uint32_t bytes; uint16_t selector, reserved; char name[56]; } file;
        read_bytes(&file, sizeof(file));
        unsigned j = 0;
        while (j < sizeof(name) && file.name[j] == name[j]) ++j;
        if (j != sizeof(name)) continue;
        if (__builtin_bswap32(file.bytes) != size || file.reserved) return false;
        *select = file.selector;
        return true;
    }
    return false;
}

// Little-endian synthetic route and calibration supplied by the host.
struct module {
    uint32_t slot, generation, i2c;
    uint16_t slave, phy, lanes, eeprom, clock_pin, reset_pin, select_pin, variant, reg, sensor;
};
_Static_assert(sizeof(struct module) == 32 && sizeof(struct MadridVideoFormat) == 24, "camera wire format");

static bool snapshot(void *ctx, unsigned slot, struct MadridCameraState *out)
{
    const struct module *m = ctx;
    if (slot != m->slot || slot >= SLOTS || m->variant != 'a') return false;
    *out = (struct MadridCameraState){
        m->generation, m->i2c, 1000000, 19200000, 1u << (slot*4), 1800000,
        m->slave, m->phy, m->lanes, m->eeprom, m->clock_pin, m->reset_pin, m->select_pin,
        (char)m->variant, true, true, true, true, true, true
    };
    return true;
}

static int read_id(void *ctx, const struct MadridCameraRead *r, uint8_t reply[2])
{
    const struct module *m = ctx;
    if (r->generation != m->generation || r->i2c != m->i2c || r->slave != m->slave ||
        r->offset[0] != (m->reg >> 8) || r->offset[1] != (m->reg & 255)) return -1;
    reply[0] = m->sensor >> 8;
    reply[1] = m->sensor;
    return 2;
}

// Map Y and UV to reversed physical pages. The planes also straddle a
// 2 MiB IOVA boundary, requiring distinct L3 tables.
static _Alignas(PAGE) uint8_t buffers[4][PAGE];
static _Alignas(PAGE) uint64_t pool[12 * 512];
static const uint8_t *pixel[8];

static int stage(const struct MadridVideoFormat *format, uint64_t generation)
{
    enum { RW = ArmSmmu4KRead | ArmSmmu4KWrite, RO = ArmSmmu4KRead };
    const struct MadridVideoMapping maps[] = {
        {5440, 0x32000000, PAGE, 0, sizeof(*format)},
        {5444, 0x100000, PAGE, 0, PAGE},
        {5443, 0x1fc000, PAGE*2, 0, FRAME}
    };
    const ArmSmmu4KRange ranges[] = {
        {maps[0].iova, (uintptr_t)buffers[0], PAGE, RW, 1, 3},
        {maps[1].iova, (uintptr_t)buffers[1], PAGE, RW, 1, 3},
        {maps[2].iova, (uintptr_t)buffers[3], PAGE, RO, 1, 3},
        {maps[2].iova + PAGE, (uintptr_t)buffers[2], PAGE, RO, 1, 3}
    };
    const struct MadridVideoBacking backing[] = {
        {generation, ranges, 1}, {generation, ranges+1, 1}, {generation, ranges+2, 2}
    };
    const ArmSmmu4KConfig cfg = {32, 40, (uintptr_t)pool, 16};
    struct MadridVideoPlan plan;
    CHECK(madrid_video_tables(format, maps, backing, 3, generation+1, &cfg, pool, 12, &plan)
          == ArmSmmu4KStateMismatch);
    CHECK(madrid_video_tables(format, maps, backing, 3, generation, &cfg, pool, 12, &plan)
          == ArmSmmu4KSuccess);
    CHECK(plan.generation == generation && plan.pool_pages == 12 &&
          plan.sid[MADRID_VIDEO_PIXEL] == maps[MADRID_VIDEO_PIXEL].sid);

    const ArmSmmu4KResult *root = &plan.root[MADRID_VIDEO_PIXEL];
    CHECK(root->root_physical == (uintptr_t)(pool + 8*512) &&
          root->leaf_pages == 8 && root->table_pages == 4);
    const uint64_t address = UINT64_C(0x0000fffffffff000);
    for (unsigned i = 0; i < 8; ++i) {
        uint64_t va = maps[MADRID_VIDEO_PIXEL].iova + i*4096;
        const uint64_t *table = (const uint64_t *)(uintptr_t)root->root_physical;
        for (unsigned shift = 30; shift > 12; shift -= 9) {
            uint64_t entry = table[(va >> shift) & 511], next = entry & address;
            CHECK((entry & ~address) == 3 && next >= root->root_physical &&
                  next < root->root_physical + 4096*root->table_pages);
            table = (const uint64_t *)(uintptr_t)next;
        }
        uint64_t leaf = table[(va >> 12) & 511];
        CHECK((leaf & ~address) == ((UINT64_C(3) << 53) | 0xfc7));
        CHECK((leaf & address) == (uintptr_t)buffers[3 - i/4] + 4096*(i%4));
        pixel[i] = (const uint8_t *)(uintptr_t)(leaf & address);
    }
    return 0;
}

// Downsample each component separately. Each 2x2 cell lies within one
// 4 KiB leaf, including the interleaved chroma samples in the UV plane.
static void preview(unsigned offset, unsigned rows, unsigned channels)
{
    for (unsigned y = 0; y < rows; y += 2) {
        unsigned pos = offset + y*WIDTH;
        const uint8_t *p = pixel[pos/4096] + pos%4096;
        for (unsigned x = 0; x < WIDTH; x += 2*channels)
            for (unsigned c = x; c < x+channels; ++c)
                emit((p[c] + p[c+channels] + p[c+WIDTH] + p[c+WIDTH+channels] + 2) >> 2);
    }
}

static int capture(void)
{
    const struct MadridCameraOps ops = {snapshot, read_id};
    struct MadridVideoFormat format;
    uint32_t magic;
    CHECK(select_input(4 + sizeof(format) + SLOTS*(sizeof(struct module) + FRAMES*(4 + FRAME))));
    read_bytes(&magic, 4);
    read_bytes(&format, sizeof(format));
    CHECK(magic == 0x3130434d && format.mode == MADRID_AVC_ENCODE &&
          format.width == WIDTH && format.height == HEIGHT && format.fps_numerator == 30000 &&
          format.fps_denominator == 1001 && madrid_video_format(&format));
    memcpy(buffers[0], &format, sizeof(format));
    for (unsigned slot = 0; slot < SLOTS; ++slot) {
        struct module m;
        struct MadridCameraProbe probe;
        read_bytes(&m, sizeof(m));
        CHECK(m.slot == slot);
        m.sensor ^= 1;
        CHECK(!madrid_camera_probe(&ops, &m, slot, m.generation, &probe));
        m.sensor ^= 1;
        CHECK(madrid_camera_probe(&ops, &m, slot, m.generation, &probe));
        int error = stage(&format, probe.generation);
        if (error) return error;
        for (unsigned f = 0; f < FRAMES; ++f) {
            uint32_t pts;
            read_bytes(&pts, 4);
            CHECK(pts == f * format.fps_denominator);
            read_bytes(buffers[3], PAGE);
            read_bytes(buffers[2], PAGE/2);
            word(probe.slot);
            word(probe.identity.sensor_id);
            word(probe.generation);
            word(pts);
            preview(0, HEIGHT, 1);
            preview(PAGE, HEIGHT/2, 2);
        }
    }
    return 0;
}

void run(void)
{
    int error = capture();
    word(error ? 0x4c494146 : 0x53534150); // FAIL or PASS, followed by failing line.
    word(error);
}
