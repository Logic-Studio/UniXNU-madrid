#include "Madrid.h"
#include "NativeGOPWire.h"
#include "native_metal/resource_contract.h"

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
        !(vis.capability_flags & NM_VIS_SCANOUT_COMPATIBLE) ||
        (vis.capability_flags & (NM_VIS_EXTERNAL_SHARED | NM_VIS_ALIASED_IN_HEAP |
                                 NM_VIS_GMEM_APPROVED_BY_BACKEND | NM_VIS_UBWC_APPROVED_BY_BACKEND |
                                 NM_VIS_REQUIRES_CPU_CLEAN_BEFORE_GPU | NM_VIS_REQUIRES_CPU_INVALIDATE_AFTER_GPU)))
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
