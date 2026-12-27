#include "MadridScanout.h"
#include "MadridAdreno.h"
#include "MadridWiring.inc"

static_assert((unsigned)MADRID_BGRX8888 == (unsigned)NGP_BGRX8888, "GOP pixel format");

extern "C" bool madrid_gop_accept(unsigned connector, const NGPMode *mode, unsigned hz)
{
    const auto *p = madrid_panel(connector);
    if (!p || !mode || mode->version != NGP_VERSION || mode->format != NGP_BGRX8888 ||
        mode->width != p->width || mode->height != p->height ||
        mode->stride < mode->width * 4 || mode->stride % 4 ||
        mode->stride > mode->bytes / mode->height) return false;
    return madrid_dsi_mode(connector, hz) != nullptr;
}

// Convert a provider-approved linear NativeMetal surface into the kernel GOP ABI.
// The caller still owns the buffer and must wait for the producer fence before presenting.
extern "C" bool madrid_metal_scanout(unsigned connector, uint64_t panel_id, unsigned hz,
                                     uint32_t chip, uint64_t address_generation,
                                     const NmResourceDescriptor *frame, NGPMode *mode)
{
    if (chip != MADRID_ADRENO_850_V2 || !frame || !mode || !address_generation ||
        !madrid_dsi_timing(connector, panel_id, hz)) return false;
    const auto &addr = frame->gpu_addr;
    const auto &vis = frame->visibility;
    if (!frame->token.id || !frame->token.generation || frame->token.kind != NM_RES_TEXTURE_2D ||
        (frame->layout != NM_LAYOUT_LINEAR && frame->layout != NM_LAYOUT_SCANOUT_LINEAR) ||
        frame->pixel_format != NM_FMT_BGRA8_UNORM || vis.coherency_mode != NM_COHERENCY_OWNED_COHERENT ||
        frame->token.flags || addr.flags || vis.capability_flags != NM_VIS_SCANOUT_COMPATIBLE)
        return false;
    constexpr uint64_t limit = UINT64_C(1) << 39;
    if (addr.address_space_generation != address_generation || !addr.va || addr.va >= limit ||
        addr.align_bytes < 4096 || (addr.align_bytes & (addr.align_bytes - 1)) ||
        addr.va % addr.align_bytes || addr.size_bytes % 16384 || addr.size_bytes > limit - addr.va)
        return false;
    const NGPMode candidate{NGP_VERSION, NGP_BGRX8888, frame->width, frame->height,
                            frame->stride_bytes, addr.size_bytes};
    if (!madrid_gop_accept(connector, &candidate, hz)) return false;
    *mode = candidate;
    return true;
}

extern "C" bool madrid_fb_blit(const MadridFramebuffer *dst, uint64_t generation,
                               const MadridBlit *src)
{
    if (!dst || !src || !generation || generation != dst->generation || !dst->pixels ||
        !src->pixels || !dst->connector || dst->format != NGP_BGRX8888 ||
        dst->physical != dst->video.base || madrid_console_geometry(&dst->video) != dst->connector)
        return false;
    // Geometry caps width, height and pitch before the products below.
    const auto &v = dst->video;
    if (v.stride * v.height > dst->bytes || dst->bytes > UINT64_MAX - dst->physical ||
        (v.length && dst->bytes > v.length) || !src->width || !src->height ||
        src->x >= v.width || src->y >= v.height ||
        src->width > v.width - src->x || src->height > v.height - src->y)
        return false;
    const size_t row = 4u * src->width;
    const auto from = (uintptr_t)src->pixels, to = (uintptr_t)dst->pixels;
    if (((from | to | src->stride) & 3) || src->stride < row || src->bytes < row ||
        src->height - 1 > (src->bytes - row) / src->stride ||
        src->bytes > UINTPTR_MAX - from || dst->bytes > UINTPTR_MAX - to ||
        (from < to + dst->bytes && to < from + src->bytes)) return false;

    // Snapshot all loop bounds before writing. Neither padding nor adjacent
    // pixels are part of the transfer, including on the final scanline.
    const auto copy = *src;
    const size_t pitch = v.stride / 4;
    volatile uint32_t *const base = dst->pixels + copy.y * pitch + copy.x;
    for (uint32_t y = 0; y < copy.height; ++y) {
        const uint32_t *line = copy.pixels + y * (copy.stride / 4);
        for (uint32_t x = 0; x < copy.width; ++x) base[y * pitch + x] = line[x];
    }
    return true;
}

extern "C" bool madrid_fb_present(const MadridFramebuffer *dst, uint64_t generation,
                                  uint32_t chip, const MadridScanout *frame,
                                  const MadridTextureView *view)
{
    if (!dst || !frame || !view || dst->connector != frame->connector ||
        !frame->producer_sequence || frame->completed_sequence < frame->producer_sequence ||
        frame->producer_sequence != view->producer_sequence) return false;
    NGPMode mode{};
    if (!madrid_metal_scanout(frame->connector, frame->panel_id, frame->hz, chip,
                              view->address_generation, frame->texture, &mode)) return false;
    const auto &f = *frame->texture;
    if (f.token.id != view->token.id || f.token.generation != view->token.generation ||
        f.token.kind != view->token.kind || f.token.flags != view->token.flags ||
        f.gpu_addr.va != view->gpu_address || view->bytes != mode.bytes ||
        mode.bytes != ((mode.stride * mode.height + 16383) & ~UINT64_C(16383))) return false;
    const MadridBlit copy{view->pixels, view->bytes, f.stride_bytes, 0, 0, f.width, f.height};
    return madrid_fb_blit(dst, generation, &copy);
}

extern "C" ArmSmmu4KStatus madrid_scanout_tables(
    uint32_t chip, uint64_t address_generation, const MadridScanout *frames, size_t frame_count,
    const ArmSmmu4KConfig *cfg, const ArmSmmu4KRange *backing, size_t range_count,
    uint64_t *tables, size_t capacity, MadridScanoutPlan *out)
{
    if (!out) return ArmSmmu4KArgument;
    *out = {};
    if (!frames || !frame_count || frame_count > 2 || !address_generation || !cfg || !tables ||
        !capacity || !backing || !range_count || range_count > cfg->leaf_budget/4 ||
        range_count > SIZE_MAX / sizeof(*backing)) return ArmSmmu4KArgument;
    if (chip != MADRID_ADRENO_850_V2) return ArmSmmu4KUnsupported;

    MadridScanoutPlan plan{};
    unsigned order[] = {0, 1};
    for (size_t i = 0; i < frame_count; ++i) {
        const auto &f = frames[i];
        if (!f.producer_sequence || f.completed_sequence < f.producer_sequence)
            return ArmSmmu4KBusy;
        const unsigned slot = f.connector - 1;
        if (slot > 1 || (plan.mask & (1u << slot))) return ArmSmmu4KArgument;
        if (!madrid_metal_scanout(f.connector, f.panel_id, f.hz, chip, address_generation,
                                  f.texture, &plan.modes[slot])) return ArmSmmu4KStateMismatch;
        const auto &mode = plan.modes[slot];
        if (!madrid_dsi_transfer(f.connector, f.panel_id, f.hz, 0, 0, f.texture->width,
                                  f.texture->height, &plan.transfers[slot]))
            return ArmSmmu4KStateMismatch;
        // A scanout maps exactly one frame rounded to the last owned CPU page.
        if (mode.bytes != ((mode.stride * mode.height + 16383) & ~UINT64_C(16383)))
            return ArmSmmu4KBadRange;
        plan.tokens[slot] = f.texture->token;
        plan.addresses[slot] = f.texture->gpu_addr.va;
        plan.mask |= 1u << slot;
        order[i] = slot;
    }
    if (frame_count == 2) {
        if (plan.tokens[0].id == plan.tokens[1].id) return ArmSmmu4KOverlap;
        order[0] = plan.addresses[0] < plan.addresses[1] ? 0 : 1;
        order[1] = 1 - order[0];
        if (plan.addresses[order[0]] + plan.modes[order[0]].bytes > plan.addresses[order[1]])
            return ArmSmmu4KOverlap;
    }

    size_t next = 0;
    for (size_t i = 0; i < frame_count; ++i) {
        const unsigned slot = order[i];
        uint64_t current = plan.addresses[slot], end = current + plan.modes[slot].bytes;
        while (current < end) {
            if (next >= range_count) return ArmSmmu4KBadRange;
            const auto &r = backing[next];
            if (r.iova != current || !r.bytes || r.bytes > end-current ||
                r.permissions != ArmSmmu4KRead || !r.writeback ||
                (r.physical | r.bytes) % 16384 || r.physical > UINT64_MAX-r.bytes)
                return ArmSmmu4KBadRange;
            // Owned linear resources cannot share even same-attribute backing.
            for (size_t j = 0; j < next; ++j)
                if (r.physical < backing[j].physical + backing[j].bytes &&
                    backing[j].physical < r.physical + r.bytes) return ArmSmmu4KOverlap;
            current += r.bytes;
            ++next;
        }
    }
    if (next != range_count) return ArmSmmu4KBadRange;
    const auto status = madrid_gpu_tables(chip, cfg, backing, next, tables, capacity, &plan.translation);
    if (status == ArmSmmu4KSuccess) *out = plan;
    return status;
}

extern "C" bool madrid_sde_validate(const MadridScanoutPlan *plan,
                                    const MadridSdeMapping *maps, size_t count)
{
    if (!plan || !maps || !count || count > 2 || !plan->translation.leaf_pages ||
        !plan->mask || (plan->mask & ~3u)) return false;
    // Restrict this path to 32-bit nonsecure SDE addresses. A valid GPU VA
    // alone provides no evidence of an APPS SMMU mapping.
    constexpr uint64_t end = UINT64_C(1) << 32;
    static constexpr uint64_t holes[][2] = MADRID_SDE_HOLES;
    unsigned seen = 0;
    uint64_t leaves = 0;
    for (size_t i = 0; i < count; ++i) {
        const auto &m = maps[i];
        const unsigned slot = m.connector - 1;
        if (slot > 1 || !(plan->mask & (1u << slot)) || (seen & (1u << slot))) return false;
        const auto &id = plan->tokens[slot];
        const auto &mode = plan->modes[slot];
        const auto va = plan->addresses[slot];
        constexpr uint64_t gpu_end = UINT64_C(1) << 39;
        const auto &transfer = plan->transfers[slot];
        const auto *rate = madrid_dsi_mode(m.connector, transfer.hz);
        if (!rate || rate->cell != transfer.mode_index || transfer.first_row ||
            transfer.rows != mode.height || !madrid_gop_accept(m.connector, &mode, rate->hz) ||
            mode.bytes != ((mode.stride * mode.height + 16383) & ~UINT64_C(16383)) ||
            !va || va % 4096 || va >= gpu_end || m.bytes > gpu_end-va) return false;
        if (!id.id || !id.generation || id.kind != NM_RES_TEXTURE_2D || id.flags ||
            m.token.id != id.id || m.token.generation != id.generation ||
            m.token.kind != id.kind || m.token.flags != id.flags ||
            !m.bytes || m.bytes != plan->modes[slot].bytes || m.bytes % 16384 ||
            m.iova % 4096 || m.iova >= end || m.bytes > end-m.iova) return false;
        for (const auto &hole : holes)
            if (m.iova < hole[1] && hole[0] < m.iova + m.bytes) return false;
        if (i && (maps[0].token.id == id.id ||
            (m.iova < maps[0].iova + maps[0].bytes && maps[0].iova < m.iova + m.bytes))) return false;
        seen |= 1u << slot;
        leaves += m.bytes / 4096;
    }
    return seen == plan->mask && leaves == plan->translation.leaf_pages;
}

namespace {
// Accept only the exact table format generated by the pinned ArmSmmu4K kit.
// Follow offsets inside the supplied immutable pool, never physical pointers.
bool gpu_page(const ArmSmmu4KResult &root, const uint64_t *gpu, uint64_t va,
              uint64_t physical, unsigned shareability)
{
    constexpr uint64_t mask = UINT64_C(0x0000fffffffff000);
    size_t table = 0;
    for (unsigned bit = 30; bit > 12; bit -= 9) {
        const uint64_t entry = gpu[table*512 + ((va >> bit) & 511)];
        const uint64_t address = entry & mask;
        if ((entry & ~mask) != 3 || address < root.root_physical) return false;
        const uint64_t next = (address-root.root_physical) / 4096;
        if (next <= table || next >= root.table_pages) return false;
        table = (size_t)next;
    }
    // PXN, UXN, nG, AF, AP=RO, AttrIndx=1 (WB), level 3 page.
    const uint64_t flags = (UINT64_C(3) << 53) | 0xcc7 | (shareability << 8);
    return gpu[table*512 + ((va >> 12) & 511)] == (physical | flags);
}

bool overlap(uint64_t a, uint64_t bytes_a, uint64_t b, uint64_t bytes_b)
{
    return a <= b ? b-a < bytes_a : a-b < bytes_b;
}
}

extern "C" ArmSmmu4KStatus madrid_sde_tables(
    const MadridScanoutPlan *plan, const uint64_t *gpu, size_t gpu_capacity,
    const MadridSdeMapping *maps, size_t count, const ArmSmmu4KConfig *cfg,
    const ArmSmmu4KRange *ranges, size_t range_count,
    uint64_t *tables, size_t capacity, ArmSmmu4KResult *out)
{
    if (!out) return ArmSmmu4KArgument;
    *out = {};
    if (!gpu || (uintptr_t)gpu % 8 || !tables || !cfg || !ranges || !range_count ||
        !capacity || capacity > SIZE_MAX / 4096 || gpu_capacity > SIZE_MAX / 4096 ||
        !madrid_sde_validate(plan, maps, count)) return ArmSmmu4KArgument;
    const auto &root = plan->translation;
    constexpr uint64_t end = UINT64_C(1) << 48;
    if (cfg->input_bits != 32 || root.upper_region || root.start_level != 1 || root.mair != 0xff44)
        return ArmSmmu4KUnsupported;
    if (root.table_pages < 3 || root.table_pages > gpu_capacity || root.root_physical % 4096 ||
        root.root_physical >= end || gpu_capacity > (end-root.root_physical) / 4096)
        return ArmSmmu4KBadRange;
    if (range_count > root.leaf_pages / 4 || root.leaf_pages > cfg->leaf_budget)
        return ArmSmmu4KBudget;
    if (overlap((uintptr_t)gpu, gpu_capacity*4096, (uintptr_t)tables, capacity*4096) ||
        overlap(root.root_physical, gpu_capacity*4096, cfg->table_physical, capacity*4096))
        return ArmSmmu4KOverlap;
    // Display IOVAs need not follow GPU VA order. Cover each output once,
    // allowing different fragmentation while retaining 16 KiB CPU ownership.
    const size_t first = count == 2 && maps[1].iova < maps[0].iova ? 1 : 0;
    size_t index = 0;
    for (size_t i = 0; i < count; ++i) {
        const auto &m = maps[i ^ first];
        const uint64_t base = plan->addresses[m.connector-1];
        for (uint64_t done = 0; done < m.bytes; ++index) {
            if (index >= range_count) return ArmSmmu4KBadRange;
            const auto &r = ranges[index];
            if (r.iova != m.iova+done || !r.bytes || r.bytes > m.bytes-done ||
                (r.physical | r.bytes) % 16384 || r.physical >= end || r.bytes > end-r.physical ||
                r.permissions != ArmSmmu4KRead || r.writeback != 1 ||
                (r.shareability != 2 && r.shareability != 3)) return ArmSmmu4KBadRange;
            if (overlap(r.physical, r.bytes, root.root_physical, gpu_capacity*4096))
                return ArmSmmu4KOverlap;
            for (size_t j = 0; j < index; ++j)
                if (overlap(r.physical, r.bytes, ranges[j].physical, ranges[j].bytes))
                    return ArmSmmu4KOverlap;
            for (uint64_t offset = 0; offset < r.bytes; offset += 4096)
                if (!gpu_page(root, gpu, base+done+offset, r.physical+offset, r.shareability))
                    return ArmSmmu4KStateMismatch;
            done += r.bytes;
        }
    }
    if (index != range_count) return ArmSmmu4KBadRange;
    return ArmSmmu4KBuild(cfg, ranges, range_count, tables, capacity, out);
}
