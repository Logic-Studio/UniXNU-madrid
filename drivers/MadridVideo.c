#include "MadridVideo.h"
#include "MadridWiring.inc"

static const struct MadridVideoContext video[] = MADRID_VIDEO;

/* Reject out-of-window or cross-context VIDC buffers before any provider may submit them. */
bool madrid_video_buffer(unsigned type, unsigned sid, uint64_t iova, uint64_t length)
{
    if (type >= sizeof(video) / sizeof(*video) || !length || (iova | length) % 4096) return false;
    const struct MadridVideoContext *c = &video[type];
    return (sid == c->first_sid || sid == c->alternate_sid) && iova >= c->begin &&
           iova < c->end && length <= c->end - iova;
}

struct MadridVideoLimit {
    uint16_t min_w, min_h, max_w, max_h, alignment;
    uint32_t min_blocks, max_blocks, min_bps, max_bps, min_rate, max_rate, min_fps, max_fps;
};
static const struct MadridVideoLimit limits[] = MADRID_VIDEO_LIMITS;
_Static_assert(sizeof(limits) / sizeof(*limits) == MADRID_VIDEO_MODE_COUNT, "VIDC modes");

/* Only ordinary nonsecure modes shared by all four Art v2 XML variants.
 * This is an admission check, not a performance estimate or codec provider. */
bool madrid_video_format(const struct MadridVideoFormat *format)
{
    if (!format || format->mode >= MADRID_VIDEO_MODE_COUNT || !format->fps_denominator) return false;
    const struct MadridVideoLimit *l = &limits[format->mode];
    const uint32_t w = format->width, h = format->height;
    const bool normal = w >= l->min_w && w <= l->max_w && h >= l->min_h && h <= l->max_h;
    const bool swapped = h >= l->min_w && h <= l->max_w && w >= l->min_h && w <= l->max_h;
    if ((!normal && !swapped) || w % l->alignment || h % l->alignment ||
        format->bitrate < l->min_rate || format->bitrate > l->max_rate) return false;
    // Bound the dimensions before rounding. Preserve fractional frame rates.
    const uint64_t blocks = ((w+15)/16) * ((h+15)/16);
    const uint64_t n = format->fps_numerator, d = format->fps_denominator;
    return blocks >= l->min_blocks && blocks <= l->max_blocks &&
           n >= d*l->min_fps && n <= d*l->max_fps &&
           n*blocks >= d*l->min_bps && n*blocks <= d*l->max_bps;
}

/* A single non-empty job needs control, bitstream and pixel mappings in
 * that order. Their address spaces are independent. The provider still
 * checks the pixel layout, buffer ownership and firmware session. */
bool madrid_video_request(const struct MadridVideoFormat *format,
                          const struct MadridVideoMapping *maps, size_t count)
{
    if (!maps || count != sizeof(video)/sizeof(*video) || !madrid_video_format(format)) return false;
    for (size_t i = 0; i < count; ++i) {
        const struct MadridVideoMapping *m = &maps[i];
        if (!madrid_video_buffer((unsigned)i, m->sid, m->iova, m->mapped) ||
            !m->bytes || m->offset > m->mapped || m->bytes > m->mapped - m->offset) return false;
    }
    return true;
}

_Static_assert(sizeof(video)/sizeof(*video) == MADRID_VIDC_CONTEXTS, "VIDC context count");

static bool overlap(uint64_t base, uint64_t bytes, uint64_t other, uint64_t length)
{
    return base <= other ? other-base < bytes : base-other < length;
}

static bool pool_alias(const void *tables, size_t bytes, const void *value, size_t length)
{
    return length > UINTPTR_MAX-(uintptr_t)value ||
           overlap((uintptr_t)tables, bytes, (uintptr_t)value, length);
}

static bool supported_width(unsigned n)
{
    return n == 32 || n == 36 || n == 40 || n == 42 || n == 44 || n == 48;
}

// Each context has one contiguous IOVA interval even for scattered backing.
// One L1 root plus all intersected 1 GiB and 2 MiB prefixes. The selected
// ArmSmmu4K builder always emits L3 leaves, never block descriptors.
static size_t required(const struct MadridVideoMapping *map)
{
    const uint64_t first = map->iova, last = first + map->mapped - 1;
    return 3 + (last >> 30) - (first >> 30) + (last >> 21) - (first >> 21);
}

ArmSmmu4KStatus madrid_video_tables(const struct MadridVideoFormat *format,
    const struct MadridVideoMapping *maps, const struct MadridVideoBacking *backing,
    size_t count, uint64_t generation, const ArmSmmu4KConfig *config,
    uint64_t *tables, size_t capacity, struct MadridVideoPlan *out)
{
    if (!format || !maps || !backing || count != MADRID_VIDC_CONTEXTS || !generation || !config ||
        !tables || !capacity || capacity > SIZE_MAX/4096 || (capacity & 3) ||
        ((uintptr_t)tables & 7) || !out) return ArmSmmu4KArgument;
    const size_t bytes = capacity * 4096;
    if (bytes > UINTPTR_MAX-(uintptr_t)tables ||
        pool_alias(tables, bytes, out, sizeof(*out)) || pool_alias(tables, bytes, config, sizeof(*config)) ||
        pool_alias(tables, bytes, format, sizeof(*format)) || pool_alias(tables, bytes, maps, count*sizeof(*maps)) ||
        pool_alias(tables, bytes, backing, count*sizeof(*backing))) return ArmSmmu4KOverlap;
    if (config->input_bits != 32 || !supported_width(config->output_bits)) return ArmSmmu4KUnsupported;
    const uint64_t limit = UINT64_C(1) << config->output_bits;
    const uint64_t base = config->table_physical;
    if (!base || (base & 16383) || base >= limit || bytes > limit-base ||
        !madrid_video_request(format, maps, count)) return ArmSmmu4KBadRange;

    // The codec reads its input only. The control ring is bidirectional.
    const size_t input = format->mode >= MADRID_AVC_ENCODE ? MADRID_VIDEO_PIXEL : MADRID_VIDEO_STREAM;
    size_t budget = config->leaf_budget;
    size_t fragments = MADRID_VIDC_MAX_FRAGMENTS;
    struct MadridVideoPlan plan = { .generation = generation };
    for (size_t i = 0; i < count; ++i) {
        const struct MadridVideoMapping *m = &maps[i];
        const struct MadridVideoBacking *b = &backing[i];
        if (b->generation != generation) return ArmSmmu4KStateMismatch;
        if (b->count > fragments) return ArmSmmu4KBudget;
        fragments -= b->count;
        if (!b->ranges || !b->count || b->count > m->mapped/16384 || (m->mapped & 16383))
            return ArmSmmu4KBadRange;
        if (pool_alias(tables, bytes, b->ranges, b->count*sizeof(*b->ranges))) return ArmSmmu4KOverlap;
        if (m->mapped/4096 > budget) return ArmSmmu4KBudget;
        budget -= m->mapped/4096;
        const size_t pages = (required(m)+3) & ~(size_t)3;
        if (pages > capacity-plan.pool_pages) return ArmSmmu4KCapacity;
        plan.sid[i] = m->sid;
        plan.pool_offset_pages[i] = plan.pool_pages;
        plan.pool_pages += pages;
        const unsigned perms = i == input ? ArmSmmu4KRead : (ArmSmmu4KRead | ArmSmmu4KWrite);
        uint64_t consumed = 0;
        for (size_t j = 0; j < b->count; ++j) {
            const ArmSmmu4KRange *r = &b->ranges[j];
            if (!r->physical || !r->bytes || ((r->physical | r->bytes) & 16383) ||
                r->physical >= limit || r->bytes > limit-r->physical ||
                r->iova != m->iova + consumed || r->bytes > m->mapped-consumed ||
                r->permissions != perms || r->writeback != 1 || r->shareability != 3)
                return ArmSmmu4KBadRange;
            if (overlap(base, bytes, r->physical, r->bytes)) return ArmSmmu4KOverlap;
            // Equal IOVAs in distinct contexts are valid. Shared physical
            // pages, including two fragments in one buffer, are refused.
            for (size_t k = 0; k <= i; ++k) {
                size_t stop = k == i ? j : backing[k].count;
                for (size_t n = 0; n < stop; ++n) {
                    const ArmSmmu4KRange *p = &backing[k].ranges[n];
                    if (overlap(p->physical, p->bytes, r->physical, r->bytes)) return ArmSmmu4KOverlap;
                }
            }
            consumed += r->bytes;
        }
        if (consumed != m->mapped) return ArmSmmu4KBadRange;
    }

    for (size_t i = 0; i < count; ++i) {
        const size_t used = required(&maps[i]), pages = (used+3) & ~(size_t)3;
        const size_t offset = plan.pool_offset_pages[i];
        ArmSmmu4KConfig cfg = *config;
        cfg.table_physical = base + offset*4096;
        cfg.leaf_budget = maps[i].mapped/4096;
        ArmSmmu4KResult *root = &plan.root[i];
        ArmSmmu4KStatus status = ArmSmmu4KBuild(&cfg, backing[i].ranges, backing[i].count,
                                              tables + offset*512, pages, root);
        if (status != ArmSmmu4KSuccess) return status;
        if (root->table_pages != used || root->leaf_pages != cfg.leaf_budget ||
            root->root_physical != cfg.table_physical || root->mair != 0xff44 ||
            root->start_level != 1 || root->upper_region) return ArmSmmu4KStateMismatch;
        for (size_t n = used*512; n < pages*512; ++n) tables[offset*512 + n] = 0;
    }
    *out = plan;
    return ArmSmmu4KSuccess;
}
