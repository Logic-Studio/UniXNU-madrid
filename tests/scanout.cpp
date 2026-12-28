#include "MadridScanout.h"

#define VERIFY(expr) do { if (!(expr)) return __LINE__; } while (0)

namespace {
constexpr uint32_t chip = 0x44051401;
constexpr uint64_t pool = 0x08000000, mask = 0x0000fffffffff000;
constexpr uint64_t display_pool = 0x09000000;
// GPU: one L1, three L2 and ten L3 tables across the 1 GiB split.
// SDE: one L1, two L2 and nine L3. Leave at least two spare slots per pool.
constexpr size_t capacity = 16;
alignas(4096) uint64_t tables[capacity*512]; // Host staging bytes for 4 KiB translation tables.
alignas(4096) uint64_t sde[capacity*512];

NmResourceDescriptor texture(unsigned id, uint64_t va) {
    const auto *panel = madrid_panel(id);
    NmResourceDescriptor f{};
    f.token = {id, 2, NM_RES_TEXTURE_2D, 0};
    f.layout = NM_LAYOUT_SCANOUT_LINEAR;
    f.pixel_format = NM_FMT_BGRA8_UNORM;
    f.width = panel->width;
    f.height = panel->height;
    f.stride_bytes = (f.width*4 + 255) & ~255u;
    f.gpu_addr = {va, 21, (f.stride_bytes*f.height + 16383u) & ~16383u, 4096, 0};
    f.visibility.coherency_mode = NM_COHERENCY_OWNED_COHERENT;
    f.visibility.capability_flags = NM_VIS_SCANOUT_COMPATIBLE;
    return f;
}

// Walk every mapping without relying on builder slot order. The 39-bit root
// has 512 level-one entries. Invalid and guard pages must remain absent.
uint64_t walk(uint64_t va, size_t pages, const uint64_t *data = tables, uint64_t root = pool) {
    size_t table = 0;
    for (unsigned bit = 30; bit > 12; bit -= 9) {
        uint64_t desc = data[512*table+((va >> bit)&511)];
        if (!desc) return 0;
        if ((desc & 3) != 3 || (desc & mask) < root) return UINT64_MAX;
        table = ((desc & mask) - root)/4096;
        if (table >= pages || table >= capacity) return UINT64_MAX;
    }
    return data[512*table+((va >> 12)&511)];
}
}

#ifndef MADRID_QEMU
// Host-only simulated CPU mappings. The QEMU test uses the real GOP
// allocation and a guarded texture after ExitBootServices.
static int test_present() {
    constexpr size_t words = 1280 * 2624;
    static uint32_t input[words], output[words];
    for (unsigned id = 1; id <= 2; ++id) {
        auto f = texture(id, 0x40000000);
        MadridScanout frame{id, 60, id == 1 ? 0x51325042020aULL : 0x51325342060aULL, 3, 4, &f};
        MadridTextureView view{f.token, f.gpu_addr.va, 21, 3, input, f.gpu_addr.size_bytes};
        const size_t width = f.width, height = f.height, pitch = width + 5;
        const size_t bytes = 4 * pitch * height;
        VERIFY(pitch * height + 2 <= words && view.bytes <= sizeof(input));
        const MadridBootVideo video{0x10000000, 1, pitch*4, width, height, 32, 0, 0, bytes};
        MadridFramebuffer surface{video, output+1, video.base, bytes, 5, id, NGP_BGRX8888};
        for (size_t i = 0; i < view.bytes/4; ++i) input[i] = (uint32_t)(0xa5000000u | i);
        for (size_t i = 0; i < pitch * height+2; ++i) output[i] = 0x11223344;
        auto present = [&]() { return madrid_fb_present(&surface, 5, chip, &frame, &view); };
        --view.token.generation;
        VERIFY(!present());
        ++view.token.generation;
        --view.producer_sequence;
        VERIFY(!present());
        ++view.producer_sequence;
        frame.completed_sequence = 2;
        VERIFY(!present());
        frame.completed_sequence = 3;
        ++view.address_generation;
        VERIFY(!present());
        --view.address_generation;
        view.gpu_address += 4096;
        VERIFY(!present());
        view.gpu_address -= 4096;
        --view.bytes;
        VERIFY(!present());
        ++view.bytes;
        view.pixels = output;
        VERIFY(!present());
        view.pixels = input;
        surface.physical += 4;
        VERIFY(!present());
        surface.physical -= 4;
        --surface.bytes;
        VERIFY(!present());
        ++surface.bytes;
        surface.format = NGP_RGBA16F_LINEAR;
        VERIFY(!present());
        surface.format = NGP_BGRX8888;
        surface.connector = 3-id;
        VERIFY(!present());
        surface.connector = id;
        VERIFY(!madrid_fb_present(&surface, 4, chip, &frame, &view));
        MadridBlit box{input, 20, 12, f.width-2, f.height-2, 2, 2};
        auto blit = [&]() { return madrid_fb_blit(&surface, 5, &box); };
        ++box.y;
        VERIFY(!blit());
        --box.y;
        ++box.x;
        VERIFY(!blit());
        --box.x;
        --box.bytes;
        VERIFY(!blit());
        ++box.bytes;
        box.stride = SIZE_MAX-3;
        VERIFY(!blit());
        box.stride = 12;
        for (size_t i = 0; i < pitch * height+2; ++i) VERIFY(output[i] == 0x11223344);
        VERIFY(blit());
        for (size_t y = 0; y < height; ++y)
            for (size_t x = 0; x < pitch; ++x)
                VERIFY(output[1+y*pitch+x] == (y >= height-2 && x >= width-2 && x < width ?
                       input[3*(y-(height-2))+(x-(width-2))] : 0x11223344));
        VERIFY(present());
        for (size_t y = 0; y < height; ++y)
            for (size_t x = 0; x < pitch; ++x)
                VERIFY(output[1+y*pitch+x] == (x < width ? input[y*(f.stride_bytes/4)+x] : 0x11223344));
        VERIFY(output[0] == 0x11223344 && output[1+pitch*height] == 0x11223344);
    }
    return 0;
}
#endif

int madrid_metal_test();

int madrid_scanout_test() {
    if (int fail = madrid_metal_test()) return 1000+fail;
#ifndef MADRID_QEMU
    if (int fail = test_present()) return fail;
#endif
    auto front = texture(1, 0x3fffd000); // Cross a 1 GiB boundary within the first CPU page.
    auto rear = texture(2, UINT64_C(0x180002000));
    MadridScanout frames[] = {{2, 30, 0x51325342060aULL, 6, 7, &rear},
                              {1, 120, 0x51325042020aULL, 11, 11, &front}};
    ArmSmmu4KRange ranges[] = {
        {front.gpu_addr.va, 0x04000000, 3*16384, ArmSmmu4KRead, 1, 3},
        {front.gpu_addr.va+3*16384, 0x01000000, front.gpu_addr.size_bytes-3*16384, ArmSmmu4KRead, 1, 3},
        {rear.gpu_addr.va, 0x0c000000, rear.gpu_addr.size_bytes, ArmSmmu4KRead, 1, 3},
    };
    ArmSmmu4KConfig cfg{39, 40, pool, 3728};
    MadridScanoutPlan plan{};
    auto run = [&](size_t n = 3, size_t slots = capacity) {
        return madrid_scanout_tables(chip, 21, frames, 2, &cfg, ranges, n, tables, slots, &plan);
    };
    const unsigned hz[] = {24, 30, 60, 90, 120};
    MadridSdeMapping maps[] = {{1, front.token, 0x20000, front.gpu_addr.size_bytes},
                               {2, rear.token, 0xfb75c000, rear.gpu_addr.size_bytes}};
    auto display = [&]() { return madrid_sde_validate(&plan, maps, 2); };
    ArmSmmu4KConfig apps{32, 40, display_pool, 3728};
    ArmSmmu4KResult output{};
    // Supply the rear first in IOVA order, split the first front backing span,
    // and use different 4 KiB offsets in the GPU and APPS address spaces.
    MadridSdeMapping outputs[] = {{1, front.token, 0x40001000, front.gpu_addr.size_bytes},
                                  {2, rear.token, 0x21000, rear.gpu_addr.size_bytes}};
    ArmSmmu4KRange spans[] = {
        {outputs[1].iova, ranges[2].physical, ranges[2].bytes, ArmSmmu4KRead, 1, 3},
        {outputs[0].iova, ranges[0].physical, 16384, ArmSmmu4KRead, 1, 3},
        {outputs[0].iova+16384, ranges[0].physical+16384, 32768, ArmSmmu4KRead, 1, 3},
        {outputs[0].iova+49152, ranges[1].physical, ranges[1].bytes, ArmSmmu4KRead, 1, 3},
    };
    auto stage = [&](size_t n = 4, size_t length = capacity, uint64_t *target = sde) {
        return madrid_sde_tables(&plan, tables, capacity, outputs, 2, &apps, spans, n,
                                 target, length, &output);
    };
    for (unsigned a : hz) for (unsigned b : hz) {
        frames[0].hz = a; frames[1].hz = b;
        VERIFY(run() == ArmSmmu4KSuccess && plan.mask == 3);
        VERIFY(plan.tokens[0].id == 1 && plan.tokens[1].id == 2);
        VERIFY(plan.modes[0].stride == 4864 && plan.modes[1].stride == 2560);
        VERIFY(plan.transfers[0].mode_index == madrid_dsi_mode(1, b)->cell);
        VERIFY(plan.transfers[1].mode_index == madrid_dsi_mode(2, a)->cell);
        VERIFY(plan.transfers[0].payload_bytes == 1208*2624 && plan.transfers[1].payload_bytes == 596*976);
        VERIFY(plan.translation.start_level == 1 && plan.translation.leaf_pages == 3728);
        VERIFY(plan.addresses[0] == front.gpu_addr.va && plan.addresses[1] == rear.gpu_addr.va);
        VERIFY(display());
        VERIFY(stage() == ArmSmmu4KSuccess && output.leaf_pages == 3728);
        VERIFY(plan.translation.table_pages == 14 && output.table_pages == 12);
    }
    VERIFY(output.root_physical == display_pool && output.start_level == 1 && !output.upper_region);
    for (const auto &m : outputs) {
        const uint64_t base = plan.addresses[m.connector-1];
        for (uint64_t off = 0; off < m.bytes; off += 4096) {
            uint64_t entry = walk(m.iova+off, output.table_pages, sde, display_pool);
            VERIFY(entry && entry != UINT64_MAX && entry == walk(base+off, plan.translation.table_pages));
        }
        VERIFY(!walk(m.iova-4096, output.table_pages, sde, display_pool));
        VERIFY(!walk(m.iova+m.bytes, output.table_pages, sde, display_pool));
    }
    const size_t used = output.table_pages;
    sde[0] = 99;
    VERIFY(stage(4, used-1) == ArmSmmu4KCapacity && !output.table_pages);
    VERIFY(stage(3) == ArmSmmu4KBadRange);
    VERIFY(stage(4, capacity, tables) == ArmSmmu4KOverlap);
    apps.table_physical = pool + 4096;
    VERIFY(stage() == ArmSmmu4KOverlap);
    apps.table_physical = display_pool;
    apps.leaf_budget--;
    VERIFY(stage() == ArmSmmu4KBudget);
    apps.leaf_budget++;
    apps.input_bits = 39;
    VERIFY(stage() == ArmSmmu4KUnsupported);
    apps.input_bits = 32;
    spans[3].physical += 16384;
    VERIFY(stage() == ArmSmmu4KStateMismatch);
    spans[3].physical -= 16384;
    spans[3].shareability = 2;
    VERIFY(stage() == ArmSmmu4KStateMismatch);
    spans[3].shareability = 3;
    spans[3].permissions |= ArmSmmu4KWrite;
    VERIFY(stage() == ArmSmmu4KBadRange);
    spans[3].permissions = ArmSmmu4KRead;
    ++plan.transfers[1].mode_index;
    VERIFY(!display());
    --plan.transfers[1].mode_index;
    const auto first = tables[0];
    tables[0] = (pool + 4096*capacity) | 3;
    VERIFY(stage() == ArmSmmu4KStateMismatch);
    tables[0] = first;
    const uint64_t last = ranges[1].iova+ranges[1].bytes-4096;
    size_t slot = 0;
    for (unsigned bit = 30; bit > 12; bit -= 9)
        slot = ((tables[512*slot+((last >> bit)&511)] & mask)-pool)/4096;
    auto &leaf = tables[512*slot+((last >> 12)&511)];
    const uint64_t saved = leaf;
    leaf ^= 4096;
    VERIFY(stage() == ArmSmmu4KStateMismatch);
    leaf = saved ^ (1u << 7);
    VERIFY(stage() == ArmSmmu4KStateMismatch);
    leaf = 0;
    VERIFY(stage() == ArmSmmu4KStateMismatch && sde[0] == 99 && !output.leaf_pages);
    leaf = saved;
    VERIFY(!madrid_sde_validate(&plan, maps, 1));
    maps[0].iova -= 4096;
    VERIFY(!display());
    maps[0].iova = 0xf8c94000 - maps[0].bytes;
    VERIFY(display());
    maps[0].iova += 4096;
    VERIFY(!display());
    maps[0].iova = 0x20000;
    maps[1].iova -= 4096;
    VERIFY(!display());
    maps[1].iova = UINT64_MAX - 4095;
    VERIFY(!display());
    maps[1].iova = (UINT64_C(1) << 32) - maps[1].bytes;
    VERIFY(display());
    maps[1].iova += 4096;
    VERIFY(!display());
    maps[1].iova = maps[0].iova + maps[0].bytes - 4096;
    VERIFY(!display());
    maps[1].iova += 4096;
    VERIFY(display());
    maps[1].iova++;
    VERIFY(!display());
    maps[1].iova--;
    maps[1].bytes -= 16384;
    VERIFY(!display());
    maps[1].bytes += 16384;
    maps[1].token.generation++;
    VERIFY(!display());
    maps[1].token = maps[0].token;
    VERIFY(!display());
    maps[1].connector = 1;
    VERIFY(!display());
    maps[1].connector = 2;
    maps[1].token = rear.token;
    VERIFY(display());
    const size_t pages = plan.translation.table_pages;
    size_t checked = 0;
    for (const auto &span : ranges) {
        for (uint64_t off = 0; off < span.bytes; off += 4096) {
            uint64_t desc = walk(span.iova+off, pages);
            VERIFY((desc & mask) == span.physical+off && (desc & 3) == 3);
            VERIFY(((desc >> 53)&3) == 3 && ((desc >> 6)&3) == 3);
            ++checked;
        }
    }
    VERIFY(checked == plan.translation.leaf_pages);
    for (auto &f : frames) {
        const auto &addr = f.texture->gpu_addr;
        VERIFY(!walk(addr.va-4096, pages) && !walk(addr.va+addr.size_bytes, pages));
    }
    tables[0] = 42;
    VERIFY(run(2) == ArmSmmu4KBadRange && !plan.mask);
    VERIFY(run(3, pages-1) == ArmSmmu4KCapacity && !plan.translation.leaf_pages);
    cfg.leaf_budget--;
    VERIFY(run() == ArmSmmu4KBudget);
    cfg.leaf_budget++;
    ranges[2].physical = ranges[0].physical;
    VERIFY(run() == ArmSmmu4KOverlap);
    ranges[2].physical = 0x0c000000;
    ranges[1].permissions |= ArmSmmu4KWrite;
    VERIFY(run() == ArmSmmu4KBadRange);
    ranges[1].permissions = ArmSmmu4KRead;
    ranges[1].iova += 4096;
    VERIFY(run() == ArmSmmu4KBadRange);
    ranges[1].iova -= 4096;
    frames[0].completed_sequence = 5;
    VERIFY(run() == ArmSmmu4KBusy);
    frames[0].completed_sequence = 6;
    rear.token.id = 1;
    VERIFY(run() == ArmSmmu4KOverlap);
    rear.token.id = 2;
    rear.gpu_addr.va = front.gpu_addr.va;
    VERIFY(run() == ArmSmmu4KOverlap);
    rear.gpu_addr.va = ranges[2].iova;
    rear.gpu_addr.size_bytes += 16384;
    VERIFY(run() == ArmSmmu4KBadRange);
    rear.gpu_addr.size_bytes -= 16384;
    rear.visibility.capability_flags |= 1u << 31;
    VERIFY(run() == ArmSmmu4KStateMismatch);
    rear.visibility.capability_flags = NM_VIS_SCANOUT_COMPATIBLE;
    VERIFY(tables[0] == 42 && !plan.mask && !plan.translation.table_pages);
    VERIFY(madrid_scanout_tables(chip, 21, frames, 1, &cfg, ranges+2, 1, tables, capacity, &plan)
           == ArmSmmu4KSuccess);
    VERIFY(plan.mask == 2 && !plan.modes[0].bytes && plan.translation.leaf_pages == 612);
    VERIFY(madrid_sde_validate(&plan, maps+1, 1) && !display());
    VERIFY(madrid_sde_tables(&plan, tables, capacity, outputs+1, 1, &apps, spans, 1, sde,
                              capacity, &output) == ArmSmmu4KSuccess && output.leaf_pages == 612);
    return 0;
}
