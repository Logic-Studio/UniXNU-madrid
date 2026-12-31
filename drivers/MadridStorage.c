// Read-only Madrid storage qualification. No HCI access, DMA or GPT repair.
#include "MadridStorage.h"
#include "MadridWiring.inc"

enum { CAPTURE_LIMIT = 4u << 20, HEADER = 92 };
_Static_assert(CAPTURE_LIMIT / 128 <= UINT16_MAX, "GPT index width");
_Static_assert(MADRID_STORAGE_PAGE == 4 * MADRID_UFS_LBA, "hybrid sector ratio");
_Static_assert(MADRID_FILE_EXTENTS <= UINT16_MAX && MADRID_REFERENCE_LAST_LBA < UINT32_MAX, "file extent width");
_Static_assert(MADRID_FILE_EXTENTS * sizeof(uint16_t) <= MADRID_STORAGE_PAGE, "file extent index");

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

enum Field { GPT_LABEL, GPT_GUID, GPT_START, FILE_START };
static int order(const struct Array *a, uint16_t left, uint16_t right, enum Field field)
{
    const uint8_t *p = row(a, left), *q = row(a, right);
    if (field == GPT_LABEL) return compare(p+56, q+56, 72);
    if (field == GPT_GUID) return compare(p+16, q+16, 16);
    uint64_t x = field == FILE_START ? get32(p+4) : get64(p+32);
    uint64_t y = field == FILE_START ? get32(q+4) : get64(q+32);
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
        } else if (field == FILE_START) {
            const uint8_t *p = row(a, idx[i-1]);
            if ((uint64_t)get32(p+4) + get32(p+8) > get32(row(a, idx[i])+4)) return false;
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

// SCSI block commands follow EDK II UefiScsiLib. Keep the CDB builder
// private: consumers may request only verified 16 KiB pages of LUN 0.
static bool disjoint(const void *first, size_t a, const void *second, size_t b)
{
    uintptr_t x = (uintptr_t)first, y = (uintptr_t)second;
    return x && y && a <= UINTPTR_MAX-x && b <= UINTPTR_MAX-y &&
           (x+a <= y || y+b <= x);
}

static bool receive(const struct MadridScsiPort *port, unsigned lun, const uint8_t cdb[16],
                    void *buffer, uint32_t bytes)
{
    struct MadridScsiResult r = {0, 0, UINT32_MAX, 255, 255, 255};
    return port->receive(port->context, port->generation, lun, cdb, buffer, bytes, &r) &&
           r.generation == port->generation && r.lun == lun && r.transferred == bytes &&
           !r.host_status && !r.target_status && !r.sense_bytes;
}

static bool read16(const struct MadridScsiPort *port, unsigned lun, uint64_t lba,
                   uint32_t blocks, uint8_t *buffer)
{
    if (!blocks || blocks > MADRID_STORAGE_PAGE / MADRID_UFS_LBA) return false;
    uint8_t cdb[16] = {0x88};
    for (unsigned i = 0; i < 8; ++i) cdb[9-i] = (uint8_t)(lba >> (8*i));
    cdb[13] = (uint8_t)blocks;
    return receive(port, lun, cdb, buffer, blocks * MADRID_UFS_LBA);
}

static bool capture(const struct MadridScsiPort *port, unsigned lun, uint8_t *p, size_t span,
                    size_t entries, struct MadridGpt *gpt)
{
    const uint8_t capacity[16] = {0x9e, 0x10, [13] = 32};
    if (!receive(port, lun, capacity, p, 32)) return false;
    uint64_t last = 0;
    for (unsigned i = 0; i < 8; ++i) last = (last << 8) | p[i];
    if (last < 11 || last >= UINT64_MAX / MADRID_UFS_LBA ||
        p[8] || p[9] || p[10] != 16 || p[11] || (p[12] & 1)) return false;

    // Never follow a single device-supplied LBA. Read only the fixed header
    // positions and check both CRCs before reading either partition array.
    uint8_t *q = p + 2*span - MADRID_UFS_LBA;
    if (!read16(port, lun, 1, 1, p) || !read16(port, lun, last, 1, q)) return false;
    uint32_t count = get32(p+80), stride = get32(p+84);
    uint64_t bytes = (uint64_t)count * stride;
    if (count > entries || stride < 128 || (stride & (stride-1)) ||
        bytes < MADRID_STORAGE_PAGE || bytes > span - MADRID_UFS_LBA) return false;
    uint32_t sectors = (uint32_t)((bytes + MADRID_UFS_LBA - 1) / MADRID_UFS_LBA);
    if (last < 2 * sectors + 3 ||
        !header(p, false, last, sectors) || !header(q, true, last, sectors) ||
        compare(p+40, q+40, 32) || compare(p+80, q+80, 12)) return false;
    uint8_t *backup = q - sectors*MADRID_UFS_LBA;
    for (uint32_t i = 0; i < sectors;) {
        unsigned blocks = sectors-i < 4 ? sectors-i : 4;
        if (!read16(port, lun, 2+i, blocks, p + (1+i)*MADRID_UFS_LBA) ||
            !read16(port, lun, last-sectors+i, blocks, backup + i*MADRID_UFS_LBA)) return false;
        i += blocks;
    }
    size_t length = (1+sectors) * MADRID_UFS_LBA;
    *gpt = (struct MadridGpt){p, backup, length, length, port->generation, last, lun, MADRID_UFS_LBA};
    return true;
}

bool madrid_scsi_open(struct MadridScsiVolume *v, unsigned ram_gb, unsigned storage_tb,
                       const struct MadridScsiPort *port, void *workspace, size_t bytes,
                       uint16_t *scratch, size_t entries)
{
    if (!v || v->busy || v->port.generation || !port || !port->generation || !port->receive ||
        ram_gb != 16 || storage_tb != 1 || bytes < 20 * MADRID_UFS_LBA ||
        bytes > 4 * CAPTURE_LIMIT || bytes % (4 * MADRID_UFS_LBA) ||
        !entries || entries > CAPTURE_LIMIT/128 || (uintptr_t)scratch % sizeof(*scratch)) return false;
    size_t indices = entries * sizeof(*scratch);
    if (!disjoint(v, sizeof(*v), port, sizeof(*port)) ||
        !disjoint(v, sizeof(*v), workspace, bytes) || !disjoint(v, sizeof(*v), scratch, indices) ||
        !disjoint(port, sizeof(*port), workspace, bytes) || !disjoint(port, sizeof(*port), scratch, indices) ||
        !disjoint(workspace, bytes, scratch, indices)) return false;
    struct MadridGpt data, boot;
    *v = (struct MadridScsiVolume){.port = *port, .busy = true};
    if (!capture(&v->port, 0, workspace, bytes/4, entries, &data) ||
        !capture(&v->port, 4, (uint8_t *)workspace + bytes/2, bytes/4, entries, &boot) ||
        !madrid_verify_storage(ram_gb, storage_tb, &data, &boot, scratch, entries, &v->layout)) {
        *v = (struct MadridScsiVolume){0};
        return false;
    }
    v->busy = false;
    return true;
}

static bool page_in(void *context, uint64_t generation, unsigned lun, uint64_t lba,
                    uint32_t blocks, void *buffer, size_t bytes)
{
    struct MadridScsiVolume *v = context;
    if (!v->busy || v->failed || lun || generation != v->port.generation ||
        bytes != blocks * MADRID_UFS_LBA) return false;
    if (read16(&v->port, 0, lba, blocks, buffer)) return true;
    v->failed = true;
    return false;
}

static void clear_bytes(void *buffer, size_t size)
{
    uint8_t *p = buffer;
    for (size_t i = 0; i < size; ++i) p[i] = 0;
}

// F2FS keeps its two superblocks in blocks 0 and 1, so no file can own them.
enum { FILE_VERSION = 1, FILE_FIRST = 2 };

// On success scratch lists the rows in order of their userdata block.
static bool file_map(const struct MadridScsiVolume *v, const void *table, size_t bytes,
                     uint16_t *scratch, size_t entries, struct MadridFileMap *out)
{
    if (bytes < MADRID_FILE_HEADER + MADRID_FILE_ROW || (bytes - MADRID_FILE_HEADER) % MADRID_FILE_ROW ||
        (uintptr_t)scratch % sizeof(*scratch)) return false;
    size_t count = (bytes - MADRID_FILE_HEADER) / MADRID_FILE_ROW;
    if (count > MADRID_FILE_EXTENTS || count > entries ||
        !disjoint(v, sizeof(*v), table, bytes) || !disjoint(v, sizeof(*v), scratch, count * sizeof(*scratch)) ||
        !disjoint(table, bytes, scratch, count * sizeof(*scratch))) return false;
    const uint8_t *p = table;
    const uint64_t span = v->layout.last_lba - v->layout.first_lba + 1;
    const uint32_t blocks = get32(p+20);
    // Bytes 16..19 hold the CRC of the whole table, as in a GPT header.
    if (compare(p, (const uint8_t *)"MDRDFILE", 8) || get32(p+8) != FILE_VERSION || get32(p+12) != count ||
        get32(p+24) != span || get32(p+28) || get32(p+16) != crc32_bytes(p, bytes, true)) return false;

    const struct Array rows = {p + MADRID_FILE_HEADER, MADRID_FILE_ROW};
    uint64_t cursor = 0;
    for (size_t i = 0; i < count; ++i) {
        const uint8_t *r = row(&rows, (unsigned)i);
        uint32_t at = get32(r+4), n = get32(r+8);
        if (get32(r) != cursor || !n || n > blocks - cursor || at < FILE_FIRST ||
            (uint64_t)at + n > span) return false;
        cursor += n;
        scratch[i] = (uint16_t)i;
    }
    if (cursor != blocks || !unique(&rows, scratch, count, FILE_START)) return false;
    *out = (struct MadridFileMap){rows.base, (uint32_t)count, blocks};
    return true;
}

static bool ready(const struct MadridScsiVolume *v, uint64_t generation)
{
    return v && !v->busy && !v->failed && generation && generation == v->port.generation &&
           generation == v->layout.generation;
}

bool madrid_file_open(struct MadridScsiVolume *v, uint64_t generation, const void *table, size_t bytes,
                      uint16_t *scratch, size_t entries)
{
    return ready(v, generation) && !v->file.count && !v->root.generation &&
           file_map(v, table, bytes, scratch, entries, &v->file);
}

// The disk block and its run length come from the same verified row, so one
// command never crosses into neighbouring Android data.
static uint32_t file_run(const struct MadridFileMap *file, uint32_t block, uint32_t wanted, uint32_t *at)
{
    const struct Array rows = {file->rows, MADRID_FILE_ROW};
    uint32_t low = 0, high = file->count;
    while (high - low > 1) {
        uint32_t middle = low + (high - low) / 2;
        if (get32(row(&rows, middle)) <= block) low = middle;
        else high = middle;
    }
    const uint8_t *r = row(&rows, low);
    uint32_t skip = block - get32(r), n = get32(r+8);
    if (get32(r) > block || skip >= n) return 0;
    *at = get32(r+4) + skip;
    return n - skip < wanted ? n - skip : wanted;
}

static bool file_page(struct MadridScsiVolume *v, uint64_t generation, const struct MadridFileMap *file,
                      uint64_t page, void *destination, size_t bytes)
{
    const uint32_t ratio = MADRID_STORAGE_PAGE / MADRID_UFS_LBA;
    struct MadridPageRead start;
    clear_bytes(destination, bytes);
    if (bytes != MADRID_STORAGE_PAGE || !madrid_userdata_page(&v->layout, generation, 0, &start) ||
        page > (file->blocks - 1) / ratio) return false;
    uint32_t block = (uint32_t)page * ratio, left = file->blocks - block;
    if (left > ratio) left = ratio;
    for (uint8_t *p = destination; left;) {
        uint32_t at = 0, n = file_run(file, block, left, &at);
        if (!n || !page_in(v, generation, 0, start.lba + at, n, p, n * MADRID_UFS_LBA)) {
            clear_bytes(destination, bytes);
            return false;
        }
        p += n * MADRID_UFS_LBA;
        block += n;
        left -= n;
    }
    return true;
}

static bool volume_read(struct MadridScsiVolume *v, uint64_t generation, uint64_t page,
                        void *destination, size_t bytes)
{
    return v->file.count ? file_page(v, generation, &v->file, page, destination, bytes) :
           madrid_userdata_read(&v->layout, generation, page, page_in, v, destination, bytes);
}

static bool separate(const struct MadridScsiVolume *v, const void *buffer, size_t bytes)
{
    return disjoint(v, sizeof(*v), buffer, bytes) &&
           (!v->file.count || disjoint(v->file.rows, (size_t)v->file.count * MADRID_FILE_ROW, buffer, bytes));
}

bool madrid_scsi_read(struct MadridScsiVolume *v, uint64_t generation, uint64_t page,
                       void *destination, size_t bytes)
{
    if (!v || v->busy || bytes != MADRID_STORAGE_PAGE || !separate(v, destination, bytes)) return false;
    v->busy = true;
    bool ok = volume_read(v, generation, page, destination, bytes);
    v->busy = false;
    return ok;
}

// F2FS (Linux v6.18) returns a used segment to its free map only inside
// f2fs_write_checkpoint, which blocks allocation until that checkpoint is complete.
// It fills holes only where the previous checkpoint had no valid block. Each
// checkpoint first rewrites block 0 of one of its two packs with a new version. While both still match the seal, every block
// that the sealed checkpoint gave to the file is still the file's. This also holds
// for the ciphertext below dm-default-key, which the kernel cannot decrypt.
enum { SEAL_VERSION = 1, SEAL_HEADER = 32, SEAL_BLOCKS = 4, F2FS_PACK = 512 };

static bool file_above(const struct MadridFileMap *file, uint64_t limit)
{
    const struct Array rows = {file->rows, MADRID_FILE_ROW};
    for (uint32_t i = 0; i < file->count; ++i)
        if (get32(row(&rows, i)+4) < limit) return false;
    return true;
}

static bool files_apart(const struct MadridFileMap *a, const uint16_t *sorted, const struct MadridFileMap *b)
{
    const struct Array left = {a->rows, MADRID_FILE_ROW}, right = {b->rows, MADRID_FILE_ROW};
    for (uint32_t i = 0; i < b->count; ++i) {
        const uint8_t *r = row(&right, i);
        uint32_t start = get32(r+4), end = start + get32(r+8), low = 0, high = a->count;
        // Extents of one file never overlap, so only the last one before end can reach start.
        while (low < high) {
            uint32_t middle = low + (high - low) / 2;
            if (get32(row(&left, sorted[middle])+4) < end) low = middle + 1;
            else high = middle;
        }
        if (low) {
            r = row(&left, sorted[low-1]);
            if (get32(r+4) + get32(r+8) > start) return false;
        }
    }
    return true;
}

static bool seal_matches(const struct MadridScsiVolume *v, const struct MadridFileMap *file,
                         const uint8_t *table, const uint8_t *seal)
{
    const uint8_t *packs = seal + MADRID_UFS_LBA, *tail = packs + 2*MADRID_UFS_LBA;
    const uint64_t main = (uint64_t)get32(seal+28) + 2*F2FS_PACK;
    return !compare(seal, (const uint8_t *)"MDRDSEAL", 8) && get32(seal+8) == SEAL_VERSION &&
           get32(seal+12) == get32(table+16) && get32(seal+20) == file->blocks &&
           get32(seal+24) == v->layout.last_lba - v->layout.first_lba + 1 &&
           get32(seal+28) >= FILE_FIRST && file_above(file, main) && file_above(&v->file, main) &&
           zero(seal+SEAL_HEADER, MADRID_UFS_LBA-SEAL_HEADER) && zero(tail, MADRID_UFS_LBA) &&
           compare(packs, packs+MADRID_UFS_LBA, MADRID_UFS_LBA) &&
           get32(seal+16) == crc32_bytes(seal, MADRID_STORAGE_PAGE, true);
}

bool madrid_data_owned(struct MadridScsiVolume *v, uint64_t generation, const void *table, size_t bytes,
                       void *work, size_t work_bytes)
{
    if (!ready(v, generation) || !v->file.count || work_bytes != MADRID_DATA_WORK ||
        !separate(v, work, work_bytes) || !disjoint(table, bytes, work, work_bytes)) return false;
    uint8_t *seal = work, *live = seal + MADRID_STORAGE_PAGE;
    uint16_t *sorted = (uint16_t *)(void *)live;
    struct MadridFileMap file = {0};
    v->busy = true;
    bool ok = file_map(v, table, bytes, sorted, MADRID_FILE_EXTENTS, &file) && file.blocks > SEAL_BLOCKS &&
              files_apart(&file, sorted, &v->file) &&
              file_page(v, generation, &file, 0, seal, MADRID_STORAGE_PAGE) &&
              seal_matches(v, &file, table, seal);
    for (unsigned i = 0; ok && i < 2; ++i)
        ok = page_in(v, generation, 0, v->layout.first_lba + get32(seal+28) + i*F2FS_PACK, 1, live, MADRID_UFS_LBA) &&
             !compare(live, seal + (i+1)*MADRID_UFS_LBA, MADRID_UFS_LBA);
    clear_bytes(work, work_bytes);
    v->busy = false;
    return ok;
}

bool madrid_scsi_close(struct MadridScsiVolume *v, uint64_t generation)
{
    if (!v || v->busy || !generation || v->port.generation != generation) return false;
    *v = (struct MadridScsiVolume){0};
    return true;
}

// SHNGROOT is emitted by the pinned UniXNU scripts/unixnu/userdata.py.
// V57AP has two selected disk windows. Version 2 may append up to four
// private objects, none of which can be addressed by a block request.
enum { ROOT_ALIGN = 1u << 20, ROOT_HASHED = 4064, ROOT_ENTRY = 128, ROOT_HEADER = 24 };

static bool root_span(uint64_t *cursor, uint64_t offset, uint64_t length, uint64_t total)
{
    if (*cursor != offset || !length || offset >= total || length > total-offset) return false;
    // total is bounded by verified LUN 0 and aligned, so rounding cannot wrap.
    *cursor += ((length-1) / ROOT_ALIGN + 1) * ROOT_ALIGN;
    return *cursor <= total;
}

static bool root_bounds(const struct MadridStorage *layout, uint64_t generation,
                        const struct MadridRootMap *root)
{
    struct MadridPageRead first;
    if (!madrid_userdata_page(layout, generation, 0, &first) || generation != root->generation ||
        root->image_bytes % ROOT_ALIGN ||
        root->image_bytes > (layout->last_lba-layout->first_lba+1) * MADRID_UFS_LBA) return false;
    uint64_t cursor = ROOT_ALIGN;
    for (unsigned i = 0; i < 2; ++i)
        if (root->length[i] % MADRID_ROOT_BLOCK ||
            !root_span(&cursor, root->offset[i], root->length[i], root->image_bytes)) return false;
    return true;
}

static bool root_object(const uint8_t *header, unsigned i)
{
    const uint8_t *row = header + ROOT_HEADER + i*ROOT_ENTRY;
    if (get32(row+48) != MADRID_UFS_LBA || get32(row+52) != 3) return false;
    unsigned end = 0;
    while (end < 32 && row[end]) ++end;
    if (!end || end == 32 || !zero(row+end, 32-end)) return false;
    for (unsigned j = 0; j < i; ++j)
        if (!compare(row, header + ROOT_HEADER + j*ROOT_ENTRY, 32)) return false;
    return true;
}

#ifdef MADRID_KERNEL
#include "MadridFirmware.h"
static
#endif
bool madrid_root_decode(const struct MadridStorage *layout, uint64_t generation,
                         const uint8_t *header, size_t bytes, const uint8_t digest[32],
                         const uint8_t pins[2][32], struct MadridRootMap *out)
{
    if (!out) return false;
    *out = (struct MadridRootMap){0};
    if (!header || bytes != MADRID_UFS_LBA || !digest || !pins ||
        compare(header, (const uint8_t *)"SHNGROOT", 8) || compare(digest, header+ROOT_HASHED, 32) ||
        !compare(pins[0], pins[1], 32)) return false;
    uint32_t version = get32(header+8), count = get32(header+12);
    if (!((version == 1 && count == 2) || (version == 2 && count >= 3 && count <= 6))) return false;
    unsigned used = ROOT_HEADER + ROOT_ENTRY * count;
    if (!zero(header+used, ROOT_HASHED-used)) return false;
    struct MadridRootMap result = {.generation = generation, .image_bytes = get64(header+16)};
    for (unsigned i = 0; i < 2; ++i) {
        const uint8_t *row = header + ROOT_HEADER + i*ROOT_ENTRY;
        result.offset[i] = get64(row+32);
        result.length[i] = get64(row+40);
    }
    if (!root_bounds(layout, generation, &result)) return false;
    uint64_t cursor = ROOT_ALIGN;
    for (unsigned i = 0; i < count; ++i) {
        const uint8_t *row = header + ROOT_HEADER + i*ROOT_ENTRY;
        if (!root_span(&cursor, get64(row+32), get64(row+40), result.image_bytes) ||
            !zero(row+88, 40) || zero(row+56, 32)) return false;
        if (i < 2) {
            unsigned n = i ? 8 : 2;
            if (compare(row, (const uint8_t *)(i ? "SystemOS" : "OS"), n) || !zero(row+n, 32-n) ||
                get32(row+48) != MADRID_ROOT_BLOCK || get32(row+52) != 1 ||
                compare(row+56, pins[i], 32)) return false;
        } else if (!root_object(header, i)) return false;
    }
    if (cursor != result.image_bytes) return false;
    *out = result;
    return true;
}

static bool root_fits(const struct MadridScsiVolume *v)
{
    return !v->file.count || v->root.image_bytes <= (uint64_t)v->file.blocks * MADRID_UFS_LBA;
}

#ifdef MADRID_KERNEL
// XNU pexpert/device_tree.h. XNU frees the loader's tree only if /chosen/memory-map
// has a DeviceTree entry, which UniXNU never emits. The table can stay in place.
struct OpaqueDTEntry;
enum { DT_SUCCESS = 1 };
extern int SecureDTLookupEntry(const struct OpaqueDTEntry *, const char *, const struct OpaqueDTEntry **);
extern int SecureDTGetProperty(const struct OpaqueDTEntry *, const char *, const void **, unsigned int *);

static bool file_handoff(struct MadridScsiVolume *v, uint64_t generation, uint16_t *scratch, size_t entries)
{
    const struct OpaqueDTEntry *chosen = NULL;
    const void *table = NULL;
    unsigned int bytes = 0;
    // A freed or unreadable tree cannot show that no table was supplied.
    if (SecureDTLookupEntry(NULL, "/chosen", &chosen) != DT_SUCCESS) return false;
    if (SecureDTGetProperty(chosen, MADRID_FILE_PROPERTY, &table, &bytes) != DT_SUCCESS) return true;
    return madrid_file_open(v, generation, table, bytes, scratch, entries);
}

bool madrid_root_open(struct MadridScsiVolume *v, uint64_t generation, void *page, size_t bytes)
{
    static const uint8_t pins[2][32] = MADRID_ROOT_HASHES;
    if (!v || v->busy || v->failed || v->root.generation || !generation ||
        generation != v->port.generation || bytes != MADRID_STORAGE_PAGE ||
        !separate(v, page, bytes)) return false;
    const struct ccdigest_info *algorithm = ccsha256_di();
    if (!algorithm) return false;
    if (!v->file.count && !file_handoff(v, generation, page, bytes / sizeof(uint16_t))) {
        clear_bytes(page, bytes);
        return false;
    }
    if (!madrid_scsi_read(v, generation, 0, page, bytes)) return false;
    uint8_t digest[32];
    ccdigest(algorithm, ROOT_HASHED, page, digest);
    bool ok = madrid_root_decode(&v->layout, generation, page, MADRID_UFS_LBA, digest, pins, &v->root) &&
              root_fits(v);
    if (!ok) v->root = (struct MadridRootMap){0};
    clear_bytes(page, bytes);
    return ok;
}
#endif

uint64_t madrid_root_blocks(const struct MadridScsiVolume *v, uint64_t generation, unsigned window)
{
    if (!v || v->busy || v->failed || !v->port.receive || generation != v->port.generation ||
        window > MADRID_ROOT_SYSTEM_OS || !root_bounds(&v->layout, generation, &v->root) ||
        !root_fits(v)) return 0;
    return v->root.length[window] / MADRID_ROOT_BLOCK;
}

bool madrid_root_read(struct MadridScsiVolume *v, uint64_t generation, unsigned window,
                       uint64_t block, void *destination, size_t bytes, void *page, size_t page_bytes)
{
    if (!v || v->busy || !bytes || bytes > MADRID_STORAGE_PAGE || bytes % MADRID_ROOT_BLOCK ||
        page_bytes != MADRID_STORAGE_PAGE || !separate(v, destination, bytes) ||
        !separate(v, page, page_bytes) || !disjoint(page, page_bytes, destination, bytes)) return false;
    clear_bytes(destination, bytes);
    clear_bytes(page, page_bytes);
    uint64_t count = madrid_root_blocks(v, generation, window);
    if (block >= count || bytes/MADRID_ROOT_BLOCK > count-block) return false;
    uint64_t offset = v->root.offset[window] + block * MADRID_ROOT_BLOCK;
    v->busy = true;
    size_t copied = 0;
    while (copied < bytes) {
        size_t start = offset % MADRID_STORAGE_PAGE;
        size_t n = MADRID_STORAGE_PAGE-start;
        if (n > bytes-copied) n = bytes-copied;
        if (!volume_read(v, generation, offset/MADRID_STORAGE_PAGE, page, page_bytes) ||
            v->port.generation != generation || v->root.generation != generation || v->layout.generation != generation) {
            v->failed = true;
            clear_bytes(destination, bytes);
            break;
        }
        for (size_t i = 0; i < n; ++i)
            ((uint8_t *)destination)[copied+i] = ((const uint8_t *)page)[start+i];
        offset += n;
        copied += n;
    }
    clear_bytes(page, page_bytes);
    v->busy = false;
    return copied == bytes;
}
