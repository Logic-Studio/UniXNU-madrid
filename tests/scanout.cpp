#include "MadridScanout.h"

#define VERIFY(expr) do { if (!(expr)) return __LINE__; } while (0)

namespace {
constexpr uint32_t chip = 0x44051401;
constexpr uint64_t pool = 0x08000000, mask = 0x0000fffffffff000;
constexpr size_t capacity = 24;
alignas(4096) uint64_t tables[capacity*512]; // Host staging bytes for 4 KiB translation tables.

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
uint64_t walk(uint64_t va, size_t pages) {
    size_t table = 0;
    for (unsigned bit = 30; bit > 12; bit -= 9) {
        uint64_t desc = tables[512*table+((va >> bit)&511)];
        if (!desc) return 0;
        if ((desc & 3) != 3 || (desc & mask) < pool) return UINT64_MAX;
        table = ((desc & mask) - pool)/4096;
        if (table >= pages || table >= capacity) return UINT64_MAX;
    }
    return tables[512*table+((va >> 12)&511)];
}
}

int madrid_scanout_test() {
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
    for (unsigned a : hz) for (unsigned b : hz) {
        frames[0].hz = a; frames[1].hz = b;
        VERIFY(run() == ArmSmmu4KSuccess && plan.mask == 3);
        VERIFY(plan.tokens[0].id == 1 && plan.tokens[1].id == 2);
        VERIFY(plan.modes[0].stride == 4864 && plan.modes[1].stride == 2560);
        VERIFY(plan.translation.start_level == 1 && plan.translation.leaf_pages == 3728);
        VERIFY(plan.addresses[0] == front.gpu_addr.va && plan.addresses[1] == rear.gpu_addr.va);
        VERIFY(display());
    }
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
    return 0;
}
