#include "MadridVideo.h"

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)
namespace {
constexpr uint64_t address = UINT64_C(0x0000fffffffff000);
constexpr uint64_t pool = UINT64_C(0x240000000);
constexpr unsigned ro = ArmSmmu4KRead, rw = ArmSmmu4KRead | ArmSmmu4KWrite;
constexpr size_t pages = 24, words = pages * 512;

uint64_t walk(const uint64_t *tables, const ArmSmmu4KResult &root, uint64_t va) {
    size_t page = 0;
    for (unsigned shift = 30; shift > 12; shift -= 9) {
        uint64_t desc = tables[512*page + ((va >> shift) & 511)];
        if (!desc) return 0;
        if ((desc & ~address) != 3 || (desc & address) < root.root_physical) return UINT64_MAX;
        page = ((desc & address)-root.root_physical)/4096;
        if (page >= root.table_pages) return UINT64_MAX;
    }
    return tables[512*page + ((va >> 12) & 511)];
}
}

int madrid_video_test() {
    // The Windows no-CRT fixture has no stack probe runtime. Keep its
    // scratch buffer in test-only static storage. Reuse the guest stack.
#ifdef _WIN32
    static uint64_t storage[words + 2];
#else
    uint64_t storage[words + 2];
#endif
    uint64_t *tables = storage+1;
    MadridVideoFormat format{MADRID_AVC_DECODE, 3840, 2160, 60000, 1001, 50000000};
    MadridVideoMapping maps[] = {{5440, 0x3ffff000, 16384, 0, 1024},
                                 {5444, 0x1ff000, 65536, 48, 4096},
                                 {5443, 0x1ff000, 0x1000000, 0, 0xc00000}};
    ArmSmmu4KRange r[] = {
        {0x3ffff000, 0x10000000, 16384, rw, 1, 3},
        {0x1ff000, 0x30000000, 32768, ro, 1, 3}, {0x207000, 0x20000000, 32768, ro, 1, 3},
        {0x1ff000, 0x110000000ULL, 16384, rw, 1, 3},
        {0x203000, 0x08000000, 0x1000000-16384, rw, 1, 3},
    };
    MadridVideoBacking backing[] = {{41, r, 1}, {41, r+1, 2}, {41, r+3, 2}};
    ArmSmmu4KConfig cfg{32, 40, pool, 4116};
    MadridVideoPlan plan{};
    auto build = [&](size_t slots = pages, size_t contexts = 3, uint64_t gen = 41) {
        return madrid_video_tables(&format, maps, backing, contexts, gen, &cfg, tables, slots, &plan);
    };
    for (unsigned mode = 0; mode < MADRID_VIDEO_MODE_COUNT; ++mode) {
        format.mode = mode;
        maps[0].sid = mode & 1 ? 5664 : 5440;
        const unsigned input = mode < MADRID_AVC_ENCODE ? 1 : 2;
        for (unsigned i = 1; i < 5; ++i) r[i].permissions = (i < 3 ? 1u : 2u) == input ? ro : rw;
        for (auto &word : storage) word = UINT64_MAX;
        CHECK(build() == ArmSmmu4KSuccess && plan.generation == 41 && plan.pool_pages == pages);
        CHECK(storage[0] == UINT64_MAX && tables[words] == UINT64_MAX);
        constexpr size_t used[] = {5, 4, 11}, pos[] = {0, 8, 12, 24};
        for (unsigned i = 0; i < 3; ++i) {
            const auto &m = maps[i];
            const auto &root = plan.root[i];
            CHECK(plan.sid[i] == m.sid && plan.pool_offset_pages[i] == pos[i]);
            CHECK(root.root_physical == pool+4096*pos[i] && root.table_pages == used[i] &&
                  root.leaf_pages == m.mapped/4096 && root.start_level == 1 && !root.upper_region);
            auto *view = tables + 512*pos[i];
            for (size_t n = used[i]*512; n < 512*(pos[i+1]-pos[i]); ++n) CHECK(!view[n]);
            CHECK(!walk(view, root, m.iova-4096) && !walk(view, root, m.iova+m.mapped));
            for (size_t j = 0; j < backing[i].count; ++j) {
                const auto &range = backing[i].ranges[j];
                for (uint64_t off = 0; off < range.bytes; off += 4096) {
                    uint64_t entry = walk(view, root, range.iova+off);
                    CHECK((entry & address) == range.physical+off);
                    CHECK((entry & ~address) == ((UINT64_C(3) << 53) | (i == input ? 0xfc7u : 0xf47u)));
                }
            }
        }
    }

    // APV encode is last. A stale final context, malformed last fragment,
    // cross-context alias or insufficient capacity must not publish a plan.
    CHECK(format.mode == MADRID_APV_ENCODE && r[4].permissions == ro);
    plan.generation = 777;
    for (auto &word : storage) word = 123;
    CHECK(build(20) == ArmSmmu4KCapacity);
    CHECK(build(pages-1) == ArmSmmu4KArgument);
    CHECK(build(SIZE_MAX) == ArmSmmu4KArgument);
    CHECK(build(pages, 2) == ArmSmmu4KArgument);
    CHECK(build(pages, 3, 0) == ArmSmmu4KArgument);
    CHECK(build(pages, 3, 42) == ArmSmmu4KStateMismatch);
    backing[2].generation--;
    CHECK(build() == ArmSmmu4KStateMismatch);
    backing[2].generation++;
    backing[2].count = 510;
    CHECK(build() == ArmSmmu4KBudget);
    backing[2].count = 1;
    CHECK(build() == ArmSmmu4KBadRange);
    backing[2].count = 2;
    auto bad_pool = reinterpret_cast<const ArmSmmu4KRange *>(tables);
    backing[2].ranges = bad_pool;
    CHECK(build() == ArmSmmu4KOverlap);
    backing[2].ranges = r+3;
    cfg.leaf_budget--;
    CHECK(build() == ArmSmmu4KBudget);
    cfg.leaf_budget++;
    cfg.input_bits = 39;
    CHECK(build() == ArmSmmu4KUnsupported);
    cfg.input_bits = 32;
    cfg.output_bits = 32;
    CHECK(build() == ArmSmmu4KBadRange);
    cfg.output_bits = 40;
    cfg.table_physical = pool+4096;
    CHECK(build() == ArmSmmu4KBadRange);
    cfg.table_physical = pool;
    auto saved = r[4];
    for (unsigned issue = 0; issue < 15; ++issue) {
        r[4] = saved;
        switch (issue) {
            case 0: r[4].iova += 4096; break;
            case 1: r[4].physical += 4096; break;
            case 2: r[4].bytes -= 4096; break;
            case 3: r[4].permissions = rw; break;
            case 4: r[4].permissions |= ArmSmmu4KExecute; break;
            case 5: r[4].permissions |= ArmSmmu4KPrivileged; break;
            case 6: r[4].writeback = 0; break;
            case 7: r[4].shareability = 2; break;
            case 8: r[4].physical = 0; break;
            case 9: r[4].physical = (UINT64_C(1) << 40)-16384; break;
            case 10: r[4].bytes = UINT64_MAX-16383; break;
            case 11: r[4].physical = pool + 20*4096; break;
            case 12: r[4].physical = r[0].physical; break;
            case 13: r[4].physical = r[3].physical; break;
            case 14: r[4].physical = r[2].physical - r[4].bytes + 16384; break;
        }
        CHECK(build() == (issue >= 11 ? ArmSmmu4KOverlap : ArmSmmu4KBadRange));
    }
    r[4] = saved;
    maps[2].sid = 5444;
    CHECK(build() == ArmSmmu4KBadRange);
    maps[2].sid = 5443;
    maps[2].offset = 0x1000000;
    CHECK(build() == ArmSmmu4KBadRange);
    CHECK(plan.generation == 777);
    for (auto v : storage) CHECK(v == 123);
    return 0;
}
