// Read-only Madrid storage qualification. No HCI access, DMA or GPT repair.
#include "MadridStorage.h"
#include "MadridWiring.inc"

enum { CAPTURE_LIMIT = 4u << 20, HEADER = 92 };
_Static_assert(CAPTURE_LIMIT / 128 <= UINT16_MAX, "GPT index width");
_Static_assert(MADRID_STORAGE_PAGE == 4 * MADRID_UFS_LBA, "hybrid sector ratio");

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t get64(const uint8_t *p)
{
    return get32(p) | (uint64_t)get32(p+4) << 32;
}

static bool zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (p[i]) return false;
    return true;
}

static int compare(const uint8_t *a, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (a[i] != b[i]) return (int)a[i] - b[i];
    return 0;
}

// GPT header CRC is calculated with bytes 16..19 zeroed. Leave both
// original captures immutable, even on unaligned input.
static uint32_t crc32_bytes(const uint8_t *p, size_t n, bool header)
{
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < n; ++i) {
        if (!header || i < 16 || i >= 20) crc ^= p[i];
        for (unsigned b = 0; b < 8; ++b)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

struct Array {
    const uint8_t *base;
    uint32_t stride;
};

static const uint8_t *row(const struct Array *a, unsigned index)
{
    return a->base + (size_t)index * a->stride;
}

enum Field { GPT_LABEL, GPT_GUID, GPT_START };
static int order(const struct Array *a, uint16_t left, uint16_t right, enum Field field)
{
    const uint8_t *p = row(a, left), *q = row(a, right);
    if (field == GPT_LABEL) return compare(p+56, q+56, 72);
    if (field == GPT_GUID) return compare(p+16, q+16, 16);
    uint64_t x = get64(p+32), y = get64(q+32);
    return (x > y) - (x < y);
}

// Sort only caller-owned row indices. Avoid quadratic scans of a damaged
// table, variable-sized kernel stack allocations and recursion.
static void sift(const struct Array *a, uint16_t *idx, size_t n, size_t i, enum Field field)
{
    uint16_t x = idx[i];
    while (i < n / 2) {
        size_t k = i * 2 + 1;
        if (k+1 < n && order(a, idx[k], idx[k+1], field) < 0) ++k;
        if (order(a, x, idx[k], field) >= 0) break;
        idx[i] = idx[k];
        i = k;
    }
    idx[i] = x;
}

static bool unique(const struct Array *a, uint16_t *idx, size_t n, enum Field field)
{
    for (size_t i = n / 2; i; --i) sift(a, idx, n, i-1, field);
    for (size_t i = n; i > 1; --i) {
        uint16_t tmp = idx[0];
        idx[0] = idx[i-1];
        idx[i-1] = tmp;
        sift(a, idx, i-1, 0, field);
    }
    for (size_t i = 1; i < n; ++i) {
        if (field == GPT_START) {
            if (get64(row(a, idx[i-1])+40) >= get64(row(a, idx[i])+32)) return false;
        } else if (!order(a, idx[i-1], idx[i], field)) return false;
    }
    return true;
}

static bool valid_label(const uint8_t *p)
{
    bool low = false;
    for (unsigned at = 0; at < 72; at += 2) {
        unsigned value = p[at] | (unsigned)p[at+1] << 8;
        if (!value) return at && !low && zero(p+at, 72-at);
        if (low != (value >= 0xdc00 && value <= 0xdfff)) return false;
        low = value >= 0xd800 && value <= 0xdbff;
    }
    return !low;
}

static bool named(const uint8_t *p, const char *wanted)
{
    for (size_t i = 0; i < 36; ++i) {
        if (p[2*i] != (uint8_t)wanted[i] || p[2*i+1]) return false;
        if (!wanted[i]) return true;
    }
    return false;
}

static bool header(const uint8_t *h, bool backup, uint64_t last, size_t sectors)
{
    return !compare(h, (const uint8_t *)"EFI PART", 8) && get32(h+8) == 0x10000 &&
           get32(h+12) == HEADER && get32(h+16) == crc32_bytes(h, HEADER, true) &&
           !get32(h+20) && get64(h+24) == (backup ? last : 1) &&
           get64(h+32) == (backup ? 1 : last) &&
           2 + sectors <= get64(h+40) && get64(h+40) <= get64(h+48) &&
           get64(h+48) < last - sectors && !zero(h+56, 16) &&
           get64(h+72) == (backup ? last - sectors : 2);
}

static bool verify_lun(const struct MadridGpt *unit, unsigned lun, uint16_t *idx, size_t capacity)
{
    if (unit->lun != lun || unit->block_bytes != MADRID_UFS_LBA ||
        !unit->primary || !unit->backup || unit->primary_bytes != unit->backup_bytes ||
        unit->primary_bytes < 5 * MADRID_UFS_LBA || unit->primary_bytes > CAPTURE_LIMIT ||
        unit->primary_bytes % MADRID_UFS_LBA) return false;
    size_t array_bytes = unit->primary_bytes - MADRID_UFS_LBA;
    size_t sectors = array_bytes / MADRID_UFS_LBA;
    const uint8_t *p = unit->primary, *q = unit->backup + array_bytes;
    if (unit->last_block < 2 * sectors + 3 || unit->last_block >= UINT64_MAX / MADRID_UFS_LBA ||
        !header(p, false, unit->last_block, sectors) || !header(q, true, unit->last_block, sectors) ||
        compare(p+40, q+40, 32) || compare(p+80, q+80, 12)) return false;

    const struct Array a = {p + MADRID_UFS_LBA, get32(p+84)};
    uint32_t count = get32(p+80);
    uint64_t bytes = (uint64_t)count * a.stride;
    if (count > capacity || a.stride < 128 || (a.stride & (a.stride-1)) ||
        bytes < 16384 || bytes > array_bytes || bytes <= array_bytes - MADRID_UFS_LBA ||
        compare(a.base, unit->backup, bytes) ||
        get32(p+88) != crc32_bytes(a.base, bytes, false)) return false;

    size_t used = 0;
    unsigned matches = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *r = row(&a, i);
        if (zero(r, 16)) {
            if (!zero(r, a.stride)) return false;
            continue;
        }
        uint64_t lo = get64(r+32), hi = get64(r+40);
        if (zero(r+16, 16) || !valid_label(r+56) || lo > hi ||
            lo < get64(p+40) || hi > get64(p+48)) return false;
        idx[used++] = (uint16_t)i;
        if (lun == 0) {
            if (named(r+56, "userdata")) {
                if (i+1 != MADRID_REFERENCE_INDEX || lo != MADRID_REFERENCE_FIRST_LBA ||
                    hi != MADRID_REFERENCE_LAST_LBA) return false;
                ++matches;
            }
        } else {
            uint32_t budget = 0;
            if (named(r+56, "boot_a") || named(r+56, "boot_b")) budget = MADRID_BOOT_BYTES;
            if (named(r+56, "init_boot_a") || named(r+56, "init_boot_b")) budget = MADRID_INIT_BOOT_BYTES;
            if (named(r+56, "vendor_boot_a") || named(r+56, "vendor_boot_b")) budget = MADRID_VENDOR_BOOT_BYTES;
            if (budget) {
                if (hi - lo + 1 != budget / MADRID_UFS_LBA) return false;
                ++matches;
            }
        }
    }
    return matches == (lun == 0 ? 1u : 6u) && unique(&a, idx, used, GPT_GUID) &&
           unique(&a, idx, used, GPT_LABEL) && unique(&a, idx, used, GPT_START);
}

bool madrid_verify_storage(unsigned ram_gb, unsigned storage_tb,
                           const struct MadridGpt *data, const struct MadridGpt *boot,
                           uint16_t *scratch, size_t entries, struct MadridStorage *out)
{
    if (!out) return false;
    *out = (struct MadridStorage){0};
    if (ram_gb != 16 || storage_tb != 1 || !data || !boot || !scratch ||
        !data->generation || data->generation != boot->generation ||
        !verify_lun(data, 0, scratch, entries) || !verify_lun(boot, 4, scratch, entries) ||
        !compare(data->primary+56, boot->primary+56, 16)) return false;
    *out = (struct MadridStorage){data->generation, MADRID_REFERENCE_FIRST_LBA,
                                 MADRID_REFERENCE_LAST_LBA, MADRID_UFS_LBA, MADRID_REFERENCE_INDEX};
    return true;
}

bool madrid_userdata_page(const struct MadridStorage *layout, uint64_t generation, uint64_t page,
                          struct MadridPageRead *out)
{
    if (!out) return false;
    *out = (struct MadridPageRead){0};
    if (!layout || !generation || generation != layout->generation ||
        layout->first_lba != MADRID_REFERENCE_FIRST_LBA || layout->last_lba != MADRID_REFERENCE_LAST_LBA ||
        layout->sector_bytes != MADRID_UFS_LBA || layout->partition_index != MADRID_REFERENCE_INDEX)
        return false;
    const unsigned ratio = MADRID_STORAGE_PAGE / MADRID_UFS_LBA;
    uint64_t span = layout->last_lba - layout->first_lba + 1;
    if (page > (span - 1) / ratio) return false;
    uint64_t remaining = span - page * ratio;
    uint32_t blocks = remaining < ratio ? (uint32_t)remaining : ratio;
    *out = (struct MadridPageRead){layout->first_lba + page * ratio, blocks, blocks * MADRID_UFS_LBA};
    return true;
}

bool madrid_userdata_read(const struct MadridStorage *layout, uint64_t generation, uint64_t page,
                          MadridReadBlocks read_blocks, void *context, void *destination, size_t bytes)
{
    struct MadridPageRead plan;
    if (!destination || bytes != MADRID_STORAGE_PAGE) return false;
    uint8_t *buffer = destination;
    if (read_blocks && madrid_userdata_page(layout, generation, page, &plan) &&
        read_blocks(context, generation, 0, plan.lba, plan.blocks, buffer, plan.valid_bytes)) {
        for (size_t i = plan.valid_bytes; i < bytes; ++i) buffer[i] = 0;
        return true;
    }
    for (size_t i = 0; i < bytes; ++i) buffer[i] = 0;
    return false;
}
