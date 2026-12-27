#include "MadridScanout.h"
#include "MadridWiring.inc"

extern "C" bool madrid_gop_accept(unsigned connector, const NGPMode *mode, unsigned hz)
{
    const auto *p = madrid_panel(connector);
    if (!p || !mode || mode->version != NGP_VERSION || mode->format != NGP_BGRX8888 ||
        mode->width != p->width || mode->height != p->height ||
        mode->stride < mode->width * 4 || mode->stride % 4 ||
        mode->stride > mode->bytes / mode->height) return false;
    return hz == 24 || hz == 30 || hz == 60 || hz == 90 || hz == 120;
}

// Convert a provider-approved linear NativeMetal surface into the kernel GOP ABI.
// The caller still owns the buffer and must wait for the producer fence before presenting.
extern "C" bool madrid_metal_scanout(unsigned connector, uint64_t panel_id, unsigned hz,
                                     uint32_t chip, uint64_t address_generation,
                                     const NmResourceDescriptor *frame, NGPMode *mode)
{
    if (chip != 0x44051401 || !frame || !mode || !address_generation ||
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
    if (chip != 0x44051401) return ArmSmmu4KUnsupported;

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
