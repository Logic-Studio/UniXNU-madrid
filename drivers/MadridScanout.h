#pragma once
#include "Madrid.h"
#include "MadridPlatform.h"
#include "NativeGOPWire.h"
#include "native_metal/resource_contract.h"

/* The kernel provider owns these resources, immutable until the display
 * releases them. Each completion is for that token on its producer timeline.
 * The provider is responsible for verifying physical page ownership. */
struct MadridScanout {
    unsigned connector, hz;
    uint64_t panel_id, producer_sequence, completed_sequence;
    const NmResourceDescriptor *texture;
};

// The provider binds this coherent CPU mapping to a completed texture.
// Its CPU address is independent of the GPU VA and display IOVA.
struct MadridTextureView {
    NmResourceToken token;
    uint64_t gpu_address, address_generation, producer_sequence;
    const uint32_t *pixels;
    size_t bytes;
};

extern "C" bool madrid_fb_present(const MadridFramebuffer *dst, uint64_t generation,
                                   uint32_t chip, const MadridScanout *frame,
                                   const MadridTextureView *view);

struct MadridScanoutPlan {
    ArmSmmu4KResult translation;
    NGPMode modes[2];             // Indexed by connector - 1.
    MadridDsiTransfer transfers[2];
    NmResourceToken tokens[2];
    uint64_t addresses[2];
    unsigned mask;
};

/* Build an inactive GPU-side read-only mapping. The display IOMMU is separate.
 * The caller supplies iova-sorted, CPU-owned backing spans and a disjoint
 * table pool. This does not replace GPU ownership or cache maintenance. */
extern "C" ArmSmmu4KStatus madrid_scanout_tables(
    uint32_t chip, uint64_t address_generation, const MadridScanout *frames, size_t frame_count,
    const ArmSmmu4KConfig *cfg, const ArmSmmu4KRange *backing, size_t range_count,
    uint64_t *tables, size_t capacity, MadridScanoutPlan *out);

struct MadridSdeMapping {
    unsigned connector;
    NmResourceToken token;
    uint64_t iova, bytes;        // Nonsecure APPS SMMU address, supplied separately from GPU VA.
};

// Check tokens and IOVA windows only. This does not establish physical identity.
extern "C" bool madrid_sde_validate(const MadridScanoutPlan *plan,
                                    const MadridSdeMapping *maps, size_t count);

// Optional, offline APPS SMMU staging for an explicitly supplied 32-bit profile.
// Keep the GPU plan and its ArmSmmu4KBuild bytes immutable for the call. Supply
// independently sorted display ranges, a separate table pool and a disjoint
// result. No SMMU attachment, MMIO, allocation or implicit choice of context.
extern "C" ArmSmmu4KStatus madrid_sde_tables(
    const MadridScanoutPlan *plan, const uint64_t *gpu, size_t gpu_capacity,
    const MadridSdeMapping *maps, size_t count, const ArmSmmu4KConfig *cfg,
    const ArmSmmu4KRange *ranges, size_t range_count,
    uint64_t *tables, size_t capacity, ArmSmmu4KResult *out);
