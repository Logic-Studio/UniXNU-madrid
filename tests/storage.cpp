// In-memory GPT fixtures. There is no device backend in these tests.
#include "MadridStorage.h"
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

namespace {
constexpr unsigned sector = 4096, table = 4 * sector, capture = table + sector;
constexpr uint64_t first = 4870151, last = 257824761, generation = 1234567890123ULL;
struct Disk {
    uint8_t primary[capture], backup[capture];
    MadridGpt snapshot;
};
static Disk data, boot;
static uint16_t scratch[128];
static uint8_t output[16384];

void integer(uint8_t *p, uint64_t value, unsigned bytes = 8)
{
    for (unsigned i = 0; i < bytes; ++i) p[i] = (uint8_t)(value >> (8 * i));
}

// Independent bit order for the fixture generator.
uint32_t checksum(const uint8_t *p, unsigned n)
{
    uint32_t r = UINT32_MAX;
    for (unsigned i = 0; i < n; ++i) {
        for (unsigned j = 0; j < 8; ++j) {
            bool top = ((r >> 31) ^ (p[i] >> j)) & 1;
            r <<= 1;
            if (top) r ^= 0x04c11db7;
        }
    }
    uint32_t result = 0;
    for (unsigned i = 0; i < 32; ++i) result |= ((r >> i) & 1u) << (31-i);
    return ~result;
}

uint8_t *entry(Disk &d, unsigned index)
{
    return d.primary + sector + (index-1) * 128;
}

void partition(Disk &d, unsigned index, const char *name, uint64_t low, uint64_t high)
{
    uint8_t *p = entry(d, index);
    for (unsigned i = 0; i < 128; ++i) p[i] = 0;
    p[0] = 1;
    p[16] = (uint8_t)index;
    p[17] = (uint8_t)d.snapshot.lun;
    integer(p+32, low);
    integer(p+40, high);
    for (unsigned i = 0; name[i]; ++i) p[56+i*2] = (uint8_t)name[i];
}

void finish(Disk &d)
{
    uint64_t end = d.snapshot.last_block;
    for (unsigned i = 0; i < table; ++i) d.backup[i] = d.primary[sector+i];
    auto hash = checksum(d.backup, table);
    for (unsigned copy = 0; copy < 2; ++copy) {
        uint8_t *p = copy ? d.backup + table : d.primary;
        for (unsigned i = 0; i < sector; ++i) p[i] = 0;
        for (unsigned i = 0; i < 8; ++i) p[i] = "EFI PART"[i];
        integer(p+8, 0x10000, 4);
        integer(p+12, 92, 4);
        integer(p+24, copy ? end : 1);
        integer(p+32, copy ? 1 : end);
        integer(p+40, 6);
        integer(p+48, end-5);
        p[56] = (uint8_t)(1 + d.snapshot.lun);
        integer(p+72, copy ? end-4 : 2);
        integer(p+80, 128, 4);
        integer(p+84, 128, 4);
        integer(p+88, hash, 4);
        integer(p+16, checksum(p, 92), 4);
    }
}

void prepare()
{
    data.snapshot = {data.primary, data.backup, capture, capture, generation, last+5, 0, sector};
    boot.snapshot = {boot.primary, boot.backup, capture, capture, generation, 200000, 4, sector};
    for (unsigned i = sector; i < capture; ++i) data.primary[i] = boot.primary[i] = 0;
    partition(data, 36, "userdata", first, last);
    partition(data, 7, "before", first-1, first-1);
    partition(data, 65, "earlier", 6, first-2);
    // Deliberately shuffled entries. LUN 4 LBAs here are synthetic.
    partition(boot, 125, "boot_a", 1000, 25575);
    partition(boot, 4, "boot_b", 25576, 50151);
    partition(boot, 5, "init_boot_a", 50152, 52199);
    partition(boot, 3, "init_boot_b", 52200, 54247);
    partition(boot, 18, "vendor_boot_a", 54248, 87015);
    partition(boot, 6, "vendor_boot_b", 87016, 119783);
    finish(data);
    finish(boot);
}

bool qualify(MadridStorage *result)
{
    return madrid_verify_storage(16, 1, &data.snapshot, &boot.snapshot, scratch, 128, result);
}

struct Observer {
    uint64_t lba;
    uint32_t blocks, calls;
    bool complete;
};

bool read(void *context, uint64_t epoch, unsigned lun, uint64_t lba, uint32_t blocks, void *p, size_t bytes)
{
    Observer *o = (Observer *)context;
    ++o->calls;
    if (epoch != generation || lun || lba != o->lba || blocks != o->blocks || bytes != blocks*sector ||
        lba < first || lba + blocks-1 > last || p != output) return false;
    for (size_t i = 0; i < bytes; ++i) output[i] = (uint8_t)(1 + i / sector);
    return o->complete;
}
} // namespace

int madrid_storage_test()
{
    MadridStorage layout = {};
    MadridPageRead page = {};
    prepare();
    CHECK(qualify(&layout));
    CHECK(layout.first_lba == first && layout.last_lba == last && layout.generation == generation);
    CHECK(layout.sector_bytes == sector && layout.partition_index == 36);
    constexpr uint64_t final_page = (last-first) / 4;
    CHECK(!madrid_userdata_page(&layout, generation, final_page+1, &page));
    CHECK(!madrid_userdata_page(&layout, generation, UINT64_MAX, &page));
    CHECK(!madrid_userdata_page(&layout, generation-1, 0, &page));
    CHECK(madrid_userdata_page(&layout, generation, 1, &page) && page.lba == first+4 &&
          page.blocks == 4 && page.valid_bytes == 16384);
    Observer o = {first, 4, 0, true};
    CHECK(madrid_userdata_read(&layout, generation, 0, read, &o, output, sizeof(output)));
    CHECK(o.calls == 1 && output[0] == 1 && output[16383] == 4);
    o.lba = last-2;
    o.blocks = 3;
    CHECK(madrid_userdata_read(&layout, generation, final_page, read, &o, output, sizeof(output)));
    CHECK(o.calls == 2 && output[0] == 1 && output[12287] == 3);
    for (unsigned i = 12288; i < 16384; ++i) CHECK(!output[i]);
    o.complete = false;
    CHECK(!madrid_userdata_read(&layout, generation, final_page, read, &o, output, sizeof(output)));
    for (auto b : output) CHECK(!b);
    CHECK(!madrid_userdata_read(&layout, generation+1, 0, read, &o, output, sizeof(output)));
    CHECK(!madrid_userdata_read(&layout, generation, final_page+1, read, &o, output, sizeof(output)));
    CHECK(!madrid_userdata_read(&layout, generation, 0, read, &o, output, sizeof(output)-1));
    CHECK(o.calls == 3);

    CHECK(!madrid_verify_storage(12, 1, &data.snapshot, &boot.snapshot, scratch, 128, &layout));
    CHECK(!layout.generation && !layout.first_lba);
    CHECK(!madrid_verify_storage(16, 2, &data.snapshot, &boot.snapshot, scratch, 128, &layout));
    CHECK(!madrid_verify_storage(16, 1, &data.snapshot, &boot.snapshot, scratch, 127, &layout));
    CHECK(!madrid_verify_storage(16, 1, &boot.snapshot, &data.snapshot, scratch, 128, &layout));
    ++boot.snapshot.generation;
    CHECK(!qualify(&layout));
    --boot.snapshot.generation;
    data.snapshot.block_bytes = 512;
    CHECK(!qualify(&layout));
    data.snapshot.block_bytes = sector;
    ++data.snapshot.last_block;
    CHECK(!qualify(&layout));
    --data.snapshot.last_block;
    --data.snapshot.backup_bytes;
    CHECK(!qualify(&layout));
    ++data.snapshot.backup_bytes;
    data.primary[16] ^= 1;
    CHECK(!qualify(&layout));
    data.primary[16] ^= 1;
    boot.backup[0] ^= 1;
    CHECK(!qualify(&layout));
    boot.backup[0] ^= 1;
    CHECK(qualify(&layout));

    // Recompute every CRC to reach the semantic validators.
    partition(data, 36, "userdata", first, last-1);
    finish(data);
    CHECK(!qualify(&layout));
    partition(data, 36, "userdata", first, last);
    entry(data, 7)[16] = 36;
    finish(data);
    CHECK(!qualify(&layout));
    partition(data, 7, "before", first-1, first);
    finish(data);
    CHECK(!qualify(&layout));
    partition(data, 7, "earlier", first-1, first-1);
    finish(data);
    CHECK(!qualify(&layout));
    partition(data, 7, "before", first-1, first-1);
    entry(data, 7)[57] = 0xd8;
    finish(data);
    CHECK(!qualify(&layout));
    prepare();
    partition(boot, 6, "vendor_boot_b", 87016, 119782);
    finish(boot);
    CHECK(!qualify(&layout));
    partition(boot, 6, "vendor_boot_a", 87016, 119783);
    finish(boot);
    CHECK(!qualify(&layout));
    CHECK(!layout.generation && !madrid_userdata_page(&layout, generation, 0, &page));
    return 0;
}
