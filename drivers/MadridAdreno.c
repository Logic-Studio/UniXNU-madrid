#include "MadridAdreno.h"
#include "MadridFirmware.h"
#include "MadridWiring.inc"

struct Selector { uint16_t kind, code; uint8_t begin, initial, count; };
struct Point { uint32_t hz, acd; uint16_t level; uint8_t lo, target, hi, lo9, target9, hi9; };
static const struct Selector selectors[] = MADRID_GPU_SELECTORS;
static const struct Point points[] = MADRID_GPU_POINTS;
static const uint8_t order[] = MADRID_GPU_ORDER;
static const uint32_t buses[2][12] = MADRID_GPU_BUSES;
static const struct MadridFile files[] = MADRID_GPU_FILES;
#define COUNT(a) (sizeof(a)/sizeof((a)[0]))

const struct MadridGpuTopology *madrid_gen8_topology(uint32_t chip)
{
    static const struct MadridGpuTopology wiring = MADRID_GPU_TOPOLOGY;
    return chip == MADRID_ADRENO_850_V2 && wiring.chip == chip ? &wiring : NULL;
}

bool madrid_gen8_level(uint32_t chip, unsigned selector, unsigned code, unsigned memory,
                       unsigned index, struct MadridGpuLevel *out)
{
    if (!out || chip != MADRID_ADRENO_850_V2 ||
        (memory != MADRID_GPU_DDR && memory != MADRID_GPU_DDR9)) return false;
    for (size_t i = 0; i < COUNT(selectors); ++i) {
        const struct Selector *s = &selectors[i];
        if (s->kind != selector || s->code != code) continue;
        if (index >= s->count || s->initial >= s->count || s->begin + s->count > COUNT(order))
            return false;
        const unsigned slot = order[s->begin + index];
        if (slot >= COUNT(points)) return false;
        const struct Point *p = &points[slot];
        const bool ddr9 = memory == MADRID_GPU_DDR9;
        const unsigned lo = ddr9 ? p->lo9 : p->lo;
        const unsigned target = ddr9 ? p->target9 : p->target;
        const unsigned hi = ddr9 ? p->hi9 : p->hi;
        const uint32_t *bus = buses[ddr9 ? 1 : 0];
        if (!lo || lo > target || target > hi || hi >= COUNT(buses[0])) return false;
        *out = (struct MadridGpuLevel){p->hz, p->level, bus[lo], bus[target], bus[hi], p->acd,
                                      s->initial, s->count, index + 1 < s->count};
        return true;
    }
    return false;
}

static const struct MadridFile *lookup(uint32_t chip, unsigned role)
{
    return chip == MADRID_ADRENO_850_V2 && role && role <= COUNT(files) ? &files[role-1] : NULL;
}

bool madrid_gen8_firmware_identity(uint32_t chip, unsigned role, size_t bytes, const uint8_t digest[32])
{
    return madrid_file_identity(lookup(chip, role), bytes, digest);
}

static uint32_t le32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

bool madrid_gmu_index(uint32_t chip, const void *file, size_t bytes, struct MadridGmuIndex *out)
{
    static const uint32_t versions[] = MADRID_GPU_VERSIONS;
    static const uint32_t spans[][2] = MADRID_GPU_SPANS;
    const struct MadridFile *record = lookup(chip, MADRID_GEN8_GMU);
    if (!record || !file || !out || bytes != record->bytes) return false;
    const uint8_t *p = file;
    struct MadridGmuIndex info = {0};
    size_t at = 0;
    for (unsigned i = 0; i < 23; ++i) {
        if (bytes - at < 16) return false;
        const uint32_t address = le32(p+at), n = le32(p+at+4);
        const uint32_t kind = le32(p+at+8), word = le32(p+at+12);
        at += 16;
        if (n > bytes - at) return false;
        if (i < 5) {
            if (address || n || kind != i+2 || word != versions[i]) return false;
            info.versions[i] = word;
        } else if (i < 7) {
            if (address || word || kind != i-3 || n != i-4) return false;
        } else {
            const uint32_t extent = i < 19 ? word : n;
            if (address != spans[i-7][0] || extent != spans[i-7][1] || !extent ||
                ((address | extent) & 3) || extent-1 > UINT32_MAX-address) return false;
            if (i < 19) {
                if (n || kind != (i < 16 ? 1u : 7u)) return false;
            } else {
                if (kind != 0xefbeaddeu || word != kind) return false;
                bool covered = false;
                for (unsigned j = 0; j < 12; ++j)
                    if (address >= spans[j][0] && n <= spans[j][1] &&
                        address-spans[j][0] <= spans[j][1]-n) covered = true;
                const unsigned slot = i-19;
                if (!covered) info.uncovered_mask |= 1u << slot;
                info.data[slot] = (struct MadridGmuSpan){(uint32_t)at, n, address};
                info.data_bytes += n;
            }
        }
        at += n;
    }
    if (at != bytes || info.uncovered_mask != 4u) return false;
    *out = info;
    return true;
}

#ifdef MADRID_KERNEL
bool madrid_gen8_check(uint32_t chip, unsigned role, const void *file, size_t bytes)
{
    if (!madrid_file_check(lookup(chip, role), file, bytes)) return false;
    struct MadridGmuIndex info;
    return role != MADRID_GEN8_GMU || madrid_gmu_index(chip, file, bytes, &info);
}
#endif
