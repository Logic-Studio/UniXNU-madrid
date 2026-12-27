#pragma once
#include "Madrid.h"

#ifdef __cplusplus
extern "C" {
#endif

// Limit the pairwise alias checks to 130816 comparisons per staging pass.
enum { MADRID_VIDC_CONTEXTS = 3, MADRID_VIDC_MAX_FRAGMENTS = 512 };

struct MadridVideoBacking {
    uint64_t generation;
    const ArmSmmu4KRange *ranges;
    size_t count;
};

struct MadridVideoPlan {
    uint64_t generation;
    uint32_t sid[MADRID_VIDC_CONTEXTS];
    size_t pool_offset_pages[MADRID_VIDC_CONTEXTS], pool_pages;
    ArmSmmu4KResult root[MADRID_VIDC_CONTEXTS];
};

// Stage one nonsecure job. Read maps and backing arrays in control, stream,
// pixel order. The caller supplies a confirmed 32-bit input / 4 KiB stage-1
// profile, stable disjoint objects and exclusively owned 16 KiB CPU pages.
// Each root starts on a separate CPU page. The budget covers all three
// contexts. Table offsets and capacities count 4 KiB pages.
//
// No MMIO or activation. Physical ownership, DMA coherency, firmware, pixel
// layout and cache maintenance remain with the provider. Discard the staging
// pool on any error. The result is published only after all three builders
// succeed. Never keep a plan across a session or generation change.
ArmSmmu4KStatus madrid_video_tables(const struct MadridVideoFormat *format,
    const struct MadridVideoMapping *maps, const struct MadridVideoBacking *backing,
    size_t count, uint64_t generation, const ArmSmmu4KConfig *config,
    uint64_t *tables, size_t capacity, struct MadridVideoPlan *out);

#ifdef __cplusplus
}
#endif
