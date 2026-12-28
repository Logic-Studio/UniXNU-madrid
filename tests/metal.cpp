#include "MadridMetal.h"
#include "MadridAdreno.h"
#include "native_metal/command_batch.h"
#include "metal/Batches.inc"

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

namespace {
constexpr uint32_t chip = MADRID_ADRENO_850_V2;
constexpr uint64_t panels[] = {0x51325042020aULL, 0x51325342060aULL};

NmResourceDescriptor registered(unsigned id)
{
    const auto *p = madrid_panel(id);
    const uint32_t pitch = (4u * p->width + 255) & ~255u;
    return {{id, 2, NM_RES_TEXTURE_2D, 0},
            {UINT64_C(0x100000000) + id * UINT64_C(0x10000000), 21,
             (pitch * p->height + 16383u) & ~16383u, 16384, 0},
            {NM_COHERENCY_OWNED_COHERENT, 3, 3, NM_VIS_SCANOUT_COMPATIBLE},
            NM_LAYOUT_SCANOUT_LINEAR, NM_FMT_BGRA8_UNORM, p->width, p->height, pitch};
}
NmFenceToken producer(unsigned id)
{
    return {NM_BACKEND_XNU_ADRENO, 0x2000u + id, 31, 500u + id};
}
bool open(MadridMetalChannel *channel, unsigned id, unsigned hz)
{
    auto start = producer(id);
    start.value -= 2;
    return madrid_metal_open(channel, chip, id, panels[id-1], hz, 21, &start);
}

#ifndef MADRID_QEMU
int corrupt(unsigned id)
{
    auto texture = registered(id);
    auto ready = producer(id);
    MadridMetalChannel c{};
    CHECK(open(&c, id, 60));
    uint8_t storage[385];
    auto *wire = storage+1;
    auto queued = [&](size_t n) { return madrid_metal_queue(&c, 100+id, &texture, &ready, wire, n); };
    memcpy(wire, batches[id-1], 384);
    for (size_t n = 0; n < 384; ++n) CHECK(!queued(n));
    CHECK(!queued(385));
    for (unsigned bit = 0; bit < 384*8; ++bit) {
        memcpy(wire, batches[id-1], 384);
        wire[bit/8] ^= (uint8_t)(1u << (bit%8));
        CHECK(!queued(384));
        // Separate wire checksum errors from incorrect mapping/ownership
        // in well-formed records emitted by a defective producer.
        if (bit/8 < 104 || bit/8 >= 108) {
            uint32_t crc = nm_command_batch_compute_checksum(wire, 384);
            memcpy(wire+104, &crc, 4);
            CHECK(!queued(384));
        }
        CHECK(!c.occupied && !c.acquired && !c.batch && !c.producer);
    }
    memcpy(wire, batches[id-1], 384);
    CHECK(queued(384));
    return 0;
}
#endif
}

int madrid_metal_test()
{
    const unsigned refresh[] = {24, 30, 60, 90, 120};
    for (unsigned id = 1; id <= 2; ++id) {
#ifndef MADRID_QEMU
        if (int fail = corrupt(id)) return fail;
#endif
        auto producerFence = producer(id);
        auto other = producer(3-id);
        auto texture = registered(id);
        const auto *wire = batches[id-1];
        for (unsigned hz : refresh) {
            MadridMetalChannel c{};
            CHECK(!madrid_metal_open(&c, NM_ADRENO740_CHIP_ID, id, panels[id-1], hz, 21, &producerFence));
            CHECK(!open(&c, id, 75) && open(&c, id, hz) && !open(&c, id, hz));
            auto enqueue = [&]() {
                return madrid_metal_queue(&c, 100+id, &texture, &producerFence, wire, 384);
            };
            CHECK(!madrid_metal_queue(&c, 100+id, &texture, &other, wire, 384));
            CHECK(!madrid_metal_queue(&c, 100+id, &texture, &producerFence, batches[2-id], 384));
            ++texture.token.generation;
            CHECK(!enqueue());
            --texture.token.generation;
            CHECK(enqueue() && !enqueue() && !madrid_metal_close(&c));
            MadridScanout held{};
            NmRetireRecord release{producerFence, texture.token};
            CHECK(!madrid_metal_acquire(&c, &held) && !madrid_metal_retire(&c, &release));
            CHECK(!madrid_metal_complete(&c, &other));
            auto stale = producerFence;
            --stale.generation;
            CHECK(!madrid_metal_complete(&c, &stale));
            stale = producerFence;
            --stale.value;
            CHECK(madrid_metal_complete(&c, &stale) && !madrid_metal_acquire(&c, &held));
            CHECK(!madrid_metal_complete(&c, &stale) && madrid_metal_complete(&c, &producerFence));
            CHECK(madrid_metal_acquire(&c, &held) && !madrid_metal_acquire(&c, &held));
            CHECK(held.texture == &c.texture && held.connector == id && held.hz == hz &&
                  held.completed_sequence == producerFence.value && held.texture->token.id == id);
            ++release.resource_token.generation;
            CHECK(!madrid_metal_retire(&c, &release));
            --release.resource_token.generation;
            --release.fence.value;
            CHECK(!madrid_metal_retire(&c, &release) && !madrid_metal_close(&c));
            ++release.fence.value;
            CHECK(madrid_metal_retire(&c, &release) && !madrid_metal_retire(&c, &release) && !enqueue());
            CHECK(madrid_metal_close(&c) && !madrid_metal_close(&c));
        }
    }
    return 0;
}

#ifdef MADRID_QEMU
extern "C" {
#include "qemu/chart.h"
__attribute__((visibility("hidden"))) extern uint32_t texture_start[];
int madrid_test_leaf(uint64_t physical);
}

// Only the synthetic guest owns this range. Its zero fill is part of the
// disposable test MH_EXECUTE, with an unmapped guard at each end.
extern "C" int madrid_test_present(const MadridFramebuffer *dst)
{
    CHECK(dst && (dst->connector == 1 || dst->connector == 2));
    const unsigned id = dst->connector;
    auto texture = registered(id);
    const auto &address = texture.gpu_addr;
    auto signal = producer(id);
    MadridMetalChannel channel{};
    CHECK(open(&channel, id, 60));
    CHECK(madrid_metal_queue(&channel, id+100, &texture, &signal, batches[id-1], 384));
    MadridScanout frame{};
    CHECK(!madrid_metal_acquire(&channel, &frame));
    const unsigned pitch = texture.stride_bytes/4;
    CHECK(address.size_bytes == (id == 1 ? 779u : 153u)*16384);
    for (unsigned y = 0; y < texture.height; ++y) {
        auto *line = texture_start + pitch*y;
        CHECK(!line[0] && !line[pitch-1]);
        for (unsigned x = texture.width; x < pitch; ++x) line[x] = 0x5aabba55;
        CHECK(madrid_chart_row(line, texture.width, texture.height, y));
        for (unsigned x = texture.width; x < pitch; ++x) CHECK(line[x] == 0x5aabba55);
    }
    __asm__ volatile ("dsb sy" ::: "memory");
    // Synthetic CPU producer. There is no live command processor or SMMU.
    CHECK(madrid_metal_complete(&channel, &signal) && madrid_metal_acquire(&channel, &frame));
    alignas(4096) uint64_t pool[10*512];
    const uint64_t base = (uintptr_t)pool, pa = (uintptr_t)texture_start;
    ArmSmmu4KConfig config{39, 40, base, (uint32_t)(address.size_bytes/4096)};
    ArmSmmu4KRange range{address.va, pa, address.size_bytes, ArmSmmu4KRead, 1, 3};
    MadridScanoutPlan plan{};
    CHECK(madrid_scanout_tables(chip, 21, &frame, 1, &config, &range, 1, pool, 10, &plan) == ArmSmmu4KSuccess);
    CHECK(plan.translation.leaf_pages == (id == 1 ? 3116u : 612u) && plan.mask == 1u << (id-1));
    constexpr uint64_t mask = UINT64_C(0x0000fffffffff000);
    for (uint64_t offset = 0; offset < address.size_bytes; offset += 4096) {
        const uint64_t va = address.va + offset;
        const uint64_t *p = pool;
        for (unsigned shift = 30; shift > 12; shift -= 9) {
            uint64_t desc = p[(va >> shift) & 511];
            CHECK((desc & 3) == 3 && (desc & mask) >= base+4096 &&
                  (desc & mask) < base + plan.translation.table_pages*4096);
            p = (const uint64_t *)(uintptr_t)(desc & mask);
        }
        uint64_t leaf = p[(va >> 12) & 511];
        CHECK((leaf & mask) == pa+offset && (leaf & 0xfff) == 0xfc7 &&
              (leaf & (3ULL << 53)) == (3ULL << 53) && madrid_test_leaf(pa+offset));
    }
    MadridTextureView view{texture.token, address.va, 21, signal.value, texture_start, address.size_bytes};
    CHECK(madrid_fb_present(dst, 1, chip, &frame, &view));
    NmRetireRecord release{signal, texture.token};
    CHECK(madrid_metal_retire(&channel, &release) && madrid_metal_close(&channel));
    return 0;
}
#endif
