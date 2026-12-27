#pragma once
#include "Madrid.h"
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

struct MadridScanoutPlan {
    ArmSmmu4KResult translation;
    NGPMode modes[2];             // Indexed by connector - 1.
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

// Validate mappings against the current immutable plan. Only a provider with
// both mappings can verify they refer to the same physical pages.
extern "C" bool madrid_sde_validate(const MadridScanoutPlan *plan,
                                    const MadridSdeMapping *maps, size_t count);
