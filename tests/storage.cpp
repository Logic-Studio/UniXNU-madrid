// In-memory GPT fixtures. There is no device backend in these tests.
#include "MadridStorage.h"
#include "MadridRootTest.inc"
#include "RootFixture.h"
#include "handoff.h"
unsigned madrid_overlay_test(MadridScsiVolume *volume, uint64_t generation);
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
static uint8_t transfers[2][24];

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

bool record_transfer(unsigned index, unsigned block, uint64_t bytes)
{
    uint64_t last;
    if (index > 1 || rootfixture::clients[index]->reportMaxValidBlock(&last) != 0 ||
        !bytes || bytes > sizeof(output)) return false;
    auto *row = transfers[index];
    integer(row, index, 4);
    integer(row+4, last+1);
    integer(row+12, block, 4);
    integer(row+16, bytes, 4);
    integer(row+20, checksum(output, (unsigned)bytes), 4);
    return true;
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

// An independent SCSI target, with no generic read or write fallback.
// During discovery exactly five commands are valid per logical unit.
struct Target {
    MadridScsiVolume *volume;
    unsigned step, fault, at;
};

bool scsi(void *ctx, uint64_t epoch, unsigned lun, const uint8_t *cmd, void *dst,
          uint32_t bytes, MadridScsiResult *r)
{
    auto &t = *static_cast<Target *>(ctx);
    if (epoch != generation || !t.volume->busy || madrid_scsi_close(t.volume, epoch) ||
        madrid_scsi_read(t.volume, epoch, 0, output, sizeof(output))) return false;
    unsigned step = ++t.step;
    if (lun != (step >= 6 && step <= 10 ? 4u : 0u)) return false;
    const Disk &disk = lun ? boot : data;
    uint64_t end = disk.snapshot.last_block;
    unsigned phase = (step-1)%5;
    uint8_t *p = static_cast<uint8_t *>(dst);
    if (step <= 10 && !phase) {
        const uint8_t expected[16] = {0x9e,0x10,0,0,0,0,0,0,0,0,0,0,0,32,0,0};
        if (bytes != 32) return false;
        for (unsigned i = 0; i < 16; ++i) if (cmd[i] != expected[i]) return false;
        for (unsigned i = 0; i < 32; ++i) p[i] = 0;
        for (int i = 7; i >= 0; --i) {
            p[i] = (uint8_t)end;
            end >>= 8;
        }
        p[10] = 0x10;
    } else {
        uint64_t lba = 0;
        for (int i = 2; i < 10; ++i) lba = (lba << 8) + cmd[i];
        if (cmd[0] != 0x88 || cmd[1] || cmd[10] || cmd[11] || cmd[12] ||
            bytes != unsigned(cmd[13]) * sector || cmd[14] || cmd[15]) return false;
        if (step <= 10) {
            if ((phase <= 2 ? sector : table) != bytes) return false;
            uint64_t expected[] = {0, 1, end, 2, end-4};
            if (lba != expected[phase]) return false;
            const uint8_t *pages[] = {nullptr, disk.primary, disk.backup+table, disk.primary+sector, disk.backup};
            for (unsigned i = 0; i < bytes; ++i) p[i] = pages[phase][i];
        } else if (step <= 12) {
            if ((step == 11 && (lba != first || bytes != 4*sector)) ||
                (step == 12 && (lba != last-2 || bytes != 3*sector))) return false;
            for (unsigned i = 0; i < bytes; ++i) p[i] = (uint8_t)(step + i / sector);
        } else {
            if (step > 16 || bytes != 4*sector) return false;
            unsigned index = (step-13)/2, next = (step-13)%2;
            if (lba != first+(index+1)*256+4*next) return false;
            for (unsigned i = 0; i < bytes; ++i) {
                unsigned block = next*32+i/512;
                p[i] = block < (index ? 35u : 33u) ? (uint8_t)((index ? 0x80 : 0x20)+block) : 0xfe;
            }
        }
    }
    *r = MadridScsiResult{generation, bytes, lun, 0, 0, 0};
    if (step != t.at) return true;
    switch (t.fault) {
        case 1: return false;
        case 2: --r->transferred; break;
        case 3: ++r->transferred; break;
        case 4: ++r->generation; break;
        case 5: r->lun ^= 4; break;
        case 6: r->host_status = 1; break;
        case 7: r->target_status = 2; break;
        case 8: r->sense_bytes = 18; break;
        case 9: p[10] = 2; break;  // 512-byte media
        case 10: p[12] = 1; break; // protection information unsupported
        case 11: p[0] ^= 1; break; // wrong capacity, header or GPT array
        case 12: p[7] = 3; for (int i = 0; i < 7; ++i) p[i] = 0; break;
    }
    return true;
}

int transport()
{
#ifdef _WIN32
    static uint8_t work[4*capture];
#else
    // Use the same temporary guest stack as the PCM test. No GPT arrays
    // are owned by the board driver or kept after this fixture returns.
    uint8_t work[4*capture];
#endif
    MadridScsiVolume v{};
    Target target{&v, 0, 0, 0};
    MadridScsiPort port{generation, scsi, &target};
    auto open = [&]() { return madrid_scsi_open(&v, 16, 1, &port, work, sizeof(work), scratch, 128); };
    auto page = [&](uint64_t index) { return madrid_scsi_read(&v, generation, index, output, sizeof(output)); };
    constexpr uint64_t tail = (last-first) / 4;
    CHECK(!madrid_scsi_open(&v, 12, 1, &port, work, sizeof(work), scratch, 128));
    CHECK(!madrid_scsi_open(&v, 16, 1, &port, work, sizeof(work)-1, scratch, 128));
    CHECK(!madrid_scsi_open(&v, 16, 1, &port, work, sizeof(work), (uint16_t *)work, 128));
    CHECK(!madrid_scsi_open(&v, 16, 1, &port, &v, sizeof(work), scratch, 128));
    CHECK(!target.step && open() && !open() && target.step == 10);
    CHECK(!madrid_scsi_close(&v, generation+1) && !page(tail+1));
    CHECK(!madrid_scsi_read(&v, generation-1, 0, output, sizeof(output)) && target.step == 10);
    CHECK(page(0) && output[0] == 11 && output[16383] == 14);
    CHECK(page(tail) && output[0] == 12 && output[12287] == 14);
    for (unsigned i = 3*sector; i < sizeof(output); ++i) CHECK(!output[i]);
    CHECK(target.step == 12);
    auto decode = [&]() {
        return madrid_root_decode(&v.layout, generation, TestHeader, sector, TestHeader+4064, TestPins, &v.root);
    };
    auto read = [&](unsigned index, uint64_t block, size_t size) {
        return madrid_root_read(&v, generation, index, block, output, size, work, sizeof(output));
    };
    CHECK(!read(0, 0, 512) && decode() && v.root.generation == generation);
    CHECK(!read(2, 0, 512) && !read(0, 32, 1024) && !read(1, UINT64_MAX, 512));
    CHECK(!read(0, 0, 0) && !read(1, 0, 513) && !read(0, 0, sizeof(output)+512));
    CHECK(!madrid_root_read(&v, generation, 0, 0, output, 512, output+1, sizeof(output)));
    CHECK(!madrid_root_read(&v, generation, 0, 0, &v, 512, work, sizeof(output)));
    CHECK(!madrid_root_read(&v, generation, 0, 0, output, 512, work, sizeof(output)-1));
    CHECK(!madrid_root_read(&v, generation-1, 0, 0, output, 512, work, sizeof(output)));
    CHECK(target.step == 12 && read(0, 31, 1024));
    for (unsigned i = 0; i < 1024; ++i) CHECK(output[i] == 0x20+31+i/512);
    CHECK(read(1, 3, sizeof(output)) && target.step == 16);
    for (unsigned i = 0; i < sizeof(output); ++i) CHECK(output[i] == 0x80+3+i/512 && !work[i]);
    CHECK(madrid_scsi_close(&v, generation) && !v.root.generation && !page(0));
    {
        using namespace rootfixture;
        IOService provider;
        CHECK(!madrid_roots_open(&provider, &v, generation) && idle());
        target = {&v, 0, 0, 0};
        CHECK(open() && page(0) && page(tail) && decode());
        CHECK(madrid_root_blocks(&v, generation, 0) == 33 && madrid_root_blocks(&v, generation, 1) == 35);
        CHECK(!madrid_root_blocks(&v, generation, 2) && !madrid_root_blocks(&v, generation-1, 0));
        CHECK(!madrid_roots_open(nullptr, &v, generation) && !madrid_roots_open(&provider, &v, generation+1));
        for (unsigned failure = Lock; failure <= Start; ++failure) {
            fault = static_cast<Fault>(failure);
            CHECK(!madrid_roots_open(&provider, &v, generation) && !published && idle());
        }
        fault = OK;
        auto *owner = madrid_roots_open(&provider, &v, generation);
        CHECK(owner && published == 2 && active == 2 && !invalid && target.step == 12);
        for (unsigned i = 0; i < 2; ++i) {
            auto *disk = clients[i];
            UInt64 limit = 0;
            bool state = false, changed = true;
            CHECK(disk->reportMaxValidBlock(&limit) == 0 && limit == 32+2*i);
            CHECK(disk->reportBlockSize(&limit) == 0 && limit == 512);
            CHECK(!disk->reportMediaState(&state, &changed) && state && !changed);
            CHECK(!disk->reportRemovability(&state) && !state && !disk->reportEjectability(&state) && !state);
            CHECK(!disk->reportWriteProtection(&state) && state && !disk->doGetFormatCapacities(nullptr, 0));
            CHECK(disk->doFormatMedia(4096) == kIOReturnNotWritable && disk->doEjectMedia() == kIOReturnUnsupported);
            CHECK(disk->getProductString()[7] == (i ? 'S' : 'O'));
        }
        Result event{};
        IOStorageCompletion done{&event, complete, io};
        IOMemoryDescriptor buffer{output, 1024, kIODirectionOut, false};
        auto send = [&](unsigned index, UInt64 block, UInt64 count) {
            return clients[index]->doAsyncReadWrite(&buffer, block, count, nullptr, &done);
        };
        CHECK(send(0, 31, 2) == kIOReturnNotWritable);
        buffer.direction = kIODirectionIn;
        CHECK(send(0, 32, 2) && send(0, UINT64_MAX, 2) && send(0, 0, 1) && send(0, 0, 0) && send(1, 0, 33));
        CHECK(clients[0]->doAsyncReadWrite(&buffer, 31, 2, nullptr, nullptr) == kIOReturnBadArgument);
        CHECK(!event.calls && target.step == 12 && !send(0, 31, 2));
        CHECK(event.calls == 1 && !event.status && event.actual == 1024 && target.step == 14);
        CHECK(record_transfer(0, 31, event.actual));
        for (unsigned i = 0; i < 1024; ++i) CHECK(output[i] == 0x20+31+i/512);
        buffer.length = sizeof(output);
        CHECK(!send(1, 3, 32) && event.calls == 2 && !event.status && event.actual == sizeof(output));
        CHECK(record_transfer(1, 3, event.actual));
        for (unsigned i = 0; i < sizeof(output); ++i) CHECK(output[i] == 0x80+3+i/512);
        CHECK(target.step == 16 && !invalid);
        target.step = 12;
        buffer.length = 1024;
        buffer.shortWrite = true;
        CHECK(!send(0, 31, 2) && event.calls == 3 && event.status == kIOReturnUnderrun && !event.actual);
        target = {&v, 12, 1, 14};
        buffer.shortWrite = false;
        CHECK(!send(0, 31, 2) && event.calls == 4 && event.status == kIOReturnIOError && !event.actual);
        CHECK(!send(0, 31, 2) && event.calls == 5 && event.status == kIOReturnNoMedia && !event.actual);
        CHECK(v.failed && !madrid_roots_close(&owner, generation+1) && active == 2);
        fault = Terminate;
        CHECK(!madrid_roots_close(&owner, generation) && owner && active == 1);
        auto *held = static_cast<MadridRootDevice *>(clients[0]);
        held->retain();
        fault = OK;
        CHECK(madrid_roots_close(&owner, generation) && !owner && !active && !attached && nodes == 2);
        CHECK(madrid_scsi_close(&v, generation));
        bool online = true;
        CHECK(!held->reportMediaState(&online, nullptr) && !online);
        CHECK(!send(0, 31, 2) && event.calls == 6 && event.status == kIOReturnNoMedia && !event.actual);
        held->release();
        published = 0;
        CHECK(idle() && target.step == 14);
    }
    for (unsigned at = 13; at <= 14; ++at) {
        for (unsigned failure = 1; failure <= 8; ++failure) {
            target = {&v, 0, failure, at};
            CHECK(open() && page(0) && page(tail) && decode() && !read(0, 31, sizeof(output)/16));
            CHECK(v.failed && target.step == at && !read(0, 0, 512) && target.step == at);
            for (unsigned i = 0; i < 1024; ++i) CHECK(!output[i] && !work[i]);
            CHECK(madrid_scsi_close(&v, generation));
        }
    }
    for (unsigned at = 1; at <= 12; ++at) {
        for (unsigned failure = 1; failure <= 8; ++failure) {
            target = {&v, 0, failure, at};
            if (at <= 10) {
                CHECK(!open() && !v.port.generation && !v.layout.generation && !page(0));
            } else {
                CHECK(open());
                if (at == 12) CHECK(page(0));
                CHECK(!page(at == 11 ? 0 : tail) && v.failed);
                for (auto b : output) CHECK(!b);
                CHECK(!page(0) && madrid_scsi_close(&v, generation));
            }
            CHECK(target.step == at && !v.busy);
        }
    }
    for (unsigned at = 1; at <= 10; ++at) {
        const bool capacity = at == 1 || at == 6;
        for (unsigned failure = capacity ? 9u : 11u; failure <= (capacity ? 12u : 11u); ++failure) {
            target = {&v, 0, failure, at};
            CHECK(!open() && !v.port.generation && !v.layout.generation);
            if ((at-1)%5 <= 2) CHECK(target.step <= ((at-1)/5)*5+3);
        }
    }
    return 0;
}

// Discover both units through the strict target, then serve one small file.
struct Scattered {
    Target discovery;
    uint64_t lba[4];
    unsigned calls, fault;
};

bool scattered(void *ctx, uint64_t epoch, unsigned lun, const uint8_t *cmd, void *dst,
               uint32_t bytes, MadridScsiResult *r)
{
    auto &s = *static_cast<Scattered *>(ctx);
    if (s.discovery.step < 10) return scsi(&s.discovery, epoch, lun, cmd, dst, bytes, r);
    uint64_t lba = 0;
    for (int i = 2; i < 10; ++i) lba = (lba << 8) + cmd[i];
    if (epoch != generation || lun || cmd[0] != 0x88 || bytes != unsigned(cmd[13]) * sector ||
        s.calls >= 4 || !s.discovery.volume->busy) return false;
    s.lba[s.calls++] = lba;
    for (unsigned i = 0; i < bytes; ++i) static_cast<uint8_t *>(dst)[i] = (uint8_t)(16*s.calls + i/sector);
    *r = MadridScsiResult{generation, bytes, 0, 0, 0, 0};
    return s.calls != s.fault;
}

unsigned file_table(uint8_t *out, const uint32_t (*rows)[3], unsigned count, uint32_t blocks)
{
    const uint32_t words[] = {1, count, 0, blocks, uint32_t(last-first+1), 0};
    const unsigned used = 32 + 12*count;
    for (unsigned i = 0; i < 8; ++i) out[i] = "MDRDFILE"[i];
    for (unsigned i = 0; i < 6; ++i) integer(out+8+4*i, words[i], 4);
    for (unsigned i = 0; i < 3*count; ++i) integer(out+32+4*i, rows[i/3][i%3], 4);
    integer(out+16, checksum(out, used), 4);
    return used;
}

int mapped()
{
    static uint8_t work[4*capture];
    alignas(2) static uint8_t table[32 + 3*12 + 256];
    constexpr size_t used = 32 + 3*12;
    // Six blocks in three pieces. The last piece ends at the last userdata LBA.
    constexpr uint32_t span = uint32_t(last-first+1);
    const uint32_t rows[3][3] = {{0, 9000, 1}, {1, 700, 2}, {3, span-3, 3}};
    CHECK(file_table(table, rows, 3, 6) == used);
    MadridScsiVolume v{};
    Scattered source{{&v, 0, 0, 0}, {}, 0, 0};
    MadridScsiPort port{generation, scattered, &source};
    auto open = [&]() { return madrid_scsi_open(&v, 16, 1, &port, work, sizeof(work), scratch, 128); };
    auto attach = [&]() { return madrid_file_open(&v, generation, table, used, scratch, 128); };
    auto page = [&](uint64_t index) { return madrid_scsi_read(&v, generation, index, output, sizeof(output)); };
    CHECK(!attach() && open());
    CHECK(!madrid_file_open(nullptr, generation, table, used, scratch, 128));
    CHECK(!madrid_file_open(&v, generation+1, table, used, scratch, 128));
    CHECK(!madrid_file_open(&v, generation, nullptr, used, scratch, 128));
    CHECK(!madrid_file_open(&v, generation, table, used, nullptr, 128));
    CHECK(!madrid_file_open(&v, generation, table, used, scratch, 2));
    CHECK(!madrid_file_open(&v, generation, table, used, (uint16_t *)(work+1), 128));
    CHECK(!madrid_file_open(&v, generation, table, used, (uint16_t *)(table+32), 128));
    CHECK(!madrid_file_open(&v, generation, &v, used, scratch, 128));
    CHECK(!v.file.count && !v.file.rows);
    v.busy = true;
    CHECK(!attach());
    v.busy = false;
    CHECK(attach() && !attach() && v.file.count == 3 && v.file.blocks == 6 && !source.calls);
    // Page 0 crosses all three pieces. Page 1 holds the two remaining blocks.
    CHECK(page(0) && source.calls == 3);
    CHECK(source.lba[0] == first+9000 && source.lba[1] == first+700 && source.lba[2] == last-2);
    const uint8_t expected[] = {16, 32, 33, 48};
    for (unsigned i = 0; i < sizeof(output); ++i) CHECK(output[i] == expected[i/sector]);
    source.calls = 0;
    CHECK(page(1) && source.calls == 1 && source.lba[0] == last-1);
    for (unsigned i = 0; i < sizeof(output); ++i) CHECK(output[i] == (i < 2*sector ? 16+i/sector : 0));
    CHECK(!page(2) && !page(UINT64_MAX) && source.calls == 1);
    CHECK(!madrid_scsi_read(&v, generation, 0, table+used-16, sizeof(output)) && source.calls == 1);
    // The two test disks need 3 MiB, so this file cannot hold their root image.
    CHECK(madrid_root_decode(&v.layout, generation, TestHeader, sector, TestHeader+4064, TestPins, &v.root));
    CHECK(!madrid_root_blocks(&v, generation, 0) && source.calls == 1);
    CHECK(madrid_scsi_close(&v, generation) && !v.file.count && !v.file.rows && !page(0));
    for (unsigned fault = 1; fault <= 3; ++fault) {
        source = {{&v, 0, 0, 0}, {}, 0, fault};
        CHECK(open() && attach() && !page(0) && v.failed && source.calls == fault);
        for (auto b : output) CHECK(!b);
        CHECK(!page(1) && source.calls == fault && madrid_scsi_close(&v, generation));
    }
    // Without a table the same volume still addresses userdata from its first LBA.
    source = {{&v, 0, 0, 0}, {}, 0, 0};
    CHECK(open() && page(2) && source.calls == 1 && source.lba[0] == first+8);
    CHECK(madrid_scsi_close(&v, generation));
    return 0;
}

// Raw blocks of the sealed file in owned() and of both checkpoint packs.
struct Sealed {
    Target discovery;
    const uint8_t *seal;
    unsigned calls, fault, changed;
};

bool sealed(void *ctx, uint64_t epoch, unsigned lun, const uint8_t *cmd, void *dst,
            uint32_t bytes, MadridScsiResult *r)
{
    auto &p = *static_cast<Sealed *>(ctx);
    if (p.discovery.step < 10) return scsi(&p.discovery, epoch, lun, cmd, dst, bytes, r);
    uint64_t lba = 0;
    for (unsigned i = 2; i < 10; ++i) lba = lba << 8 | cmd[i];
    if (epoch != generation || lun || cmd[0] != 0x88 || cmd[13] * sector != bytes) return false;
    const uint64_t at = lba - first;
    ++p.calls;
    for (unsigned i = 0; i < cmd[13]; ++i) {
        const uint64_t b = at + i;
        const int block = b == 9000 ? 0 : b == 1536 || b == 1537 ? int(b-1535) : b == 5000 ? 3 :
                          b == 512 ? 1 : b == 1024 ? 2 : -1;
        if (block < 0) return false;
        for (unsigned j = 0; j < sector; ++j) static_cast<uint8_t *>(dst)[i*sector+j] = p.seal[block*sector+j];
    }
    if (p.changed < 2 && at == 512*(p.changed+1)) static_cast<uint8_t *>(dst)[0] ^= 1;
    *r = {epoch, bytes, lun, 0, 0, 0};
    return p.calls != p.fault;
}

// A small root image that Android scattered over userdata.
struct RootFile {
    Target discovery;
    const uint32_t (*rows)[3];
    unsigned count, calls;
    bool blank;
};

bool root_file(void *ctx, uint64_t epoch, unsigned lun, const uint8_t *cmd, void *dst,
               uint32_t bytes, MadridScsiResult *r)
{
    auto &f = *static_cast<RootFile *>(ctx);
    if (f.discovery.step < 10) return scsi(&f.discovery, epoch, lun, cmd, dst, bytes, r);
    ++f.calls;
    uint64_t lba = 0;
    for (int i = 2; i < 10; ++i) lba = (lba << 8) + cmd[i];
    if (epoch != generation || lun || cmd[0] != 0x88 || lba < first || bytes != unsigned(cmd[13]) * sector) return false;
    for (unsigned n = 0; n < cmd[13]; ++n) {
        uint32_t block = UINT32_MAX;
        for (unsigned i = 0; i < f.count; ++i)
            if (lba-first+n >= f.rows[i][1] && lba-first+n < uint64_t(f.rows[i][1])+f.rows[i][2])
                block = f.rows[i][0] + uint32_t(lba-first+n-f.rows[i][1]);
        if (block == UINT32_MAX) return false; // Android owns every other block.
        for (unsigned i = 0; i < sector; ++i) {
            // 1 MiB each for the header, 33 sectors of OS and 35 of SystemOS.
            const unsigned at = (block%256)*8 + i/512, window = block/256;
            uint8_t value = 0;
            if (!block && !f.blank) value = TestKernelHeader[i];
            else if (window && at < (window == 1 ? 33u : 35u)) value = uint8_t((window == 1 ? 0x20 : 0x80) + at);
            static_cast<uint8_t *>(dst)[n*sector+i] = value;
        }
    }
    *r = MadridScsiResult{generation, bytes, 0, 0, 0, 0};
    return true;
}

// From the loader's /chosen property to 512-byte reads of both published media.
// A sealed Data file next to the root file, checked with exact buffers under ASan.
int owned()
{
    static uint8_t work[4*capture];
    alignas(2) static uint8_t root[32 + 12], table[32 + 3*12], pages[MADRID_DATA_WORK];
    static uint8_t seal[4*sector];
    const uint32_t base[1][3] = {{0, 2000, 768}}, rows[3][3] = {{0, 9000, 1}, {1, 1536, 2}, {3, 5000, 61}};
    const unsigned whole = file_table(root, base, 1, 768), used = file_table(table, rows, 3, 64);
    for (auto &b : seal) b = 0;
    for (unsigned i = 0; i < 8; ++i) seal[i] = "MDRDSEAL"[i];
    const uint32_t words[] = {1, 0, 0, 64, uint32_t(last-first+1), 512};
    for (unsigned i = 0; i < 6; ++i) integer(seal+8+4*i, words[i], 4);
    for (unsigned i = 0; i < 4; ++i) seal[12+i] = table[16+i];
    for (unsigned i = 0; i < sector; ++i) seal[sector+i] = uint8_t(i*7+1), seal[2*sector+i] = uint8_t(i*5+2);
    integer(seal+16, checksum(seal, sizeof(seal)), 4);

    MadridScsiVolume v{};
    Sealed phone{{&v, 0, 0, 0}, seal, 0, 0, 2};
    MadridScsiPort port{generation, sealed, &phone};
    auto open = [&](bool file) {
        v = {};
        phone.discovery.step = phone.calls = 0;
        return madrid_scsi_open(&v, 16, 1, &port, work, sizeof(work), scratch, 128) &&
               (!file || madrid_file_open(&v, generation, root, whole, scratch, 128));
    };
    auto check = [&]() { return madrid_data_owned(&v, generation, table, used, pages, sizeof(pages)); };
    auto cleared = [&]() {
        for (auto b : pages) if (b) return false;
        return !v.busy;
    };
    CHECK(!check());
    CHECK(open(false) && !check() && !phone.calls);     // iOS has all of userdata, so there is no Android file.
    CHECK(open(true) && check() && check() && phone.calls == 10 && cleared() && v.file.rows == root+32);
    CHECK(!madrid_data_owned(&v, generation, root, whole, pages, sizeof(pages)) && phone.calls == 10);
    CHECK(!madrid_data_owned(&v, generation, table, used, pages+1, sizeof(pages)-1) && phone.calls == 10);
    // Android completed another checkpoint, in either pack.
    for (phone.changed = 0; phone.changed < 2; ++phone.changed) CHECK(open(true) && !check() && cleared() && !v.failed);
    for (phone.fault = 1; phone.fault <= 5; ++phone.fault)
        CHECK(open(true) && !check() && v.failed && phone.calls == phone.fault && cleared() && !check());
    phone.fault = 0;
    for (unsigned at = 0; at < used; ++at) {
        table[at] ^= 1;
        CHECK(open(true) && !check() && !phone.calls && cleared());
        table[at] ^= 1;
    }
    for (unsigned at = 0; at < sizeof(seal); at += at < 64 ? 1 : 509) {
        seal[at] ^= 1;
        CHECK(open(true) && !check() && phone.calls == 3 && cleared());
        seal[at] ^= 1;
    }
    CHECK(open(true) && check() && madrid_scsi_close(&v, generation) && !check());
    return 0;
}

int handed_off()
{
    static uint8_t work[4*capture];
    alignas(2) static uint8_t table[32 + 5*12], page[16384];
    // The header page, the OS and the SystemOS each cross at least one boundary.
    const uint32_t rows[5][3] = {{0, 9000, 1}, {1, 700, 256}, {257, 252954611-3, 3}, {260, 40000, 253}, {513, 2, 255}};
    const uint32_t whole[1][3] = {{0, 0, 768}};
    const unsigned used = file_table(table, rows, 5, 768);
    MadridScsiVolume v{};
    RootFile file{{&v, 0, 0, 0}, rows, 5, 0, false};
    MadridScsiPort port{generation, root_file, &file};
    auto open = [&]() {
        v = {};
        file.discovery.step = file.calls = 0;
        return madrid_scsi_open(&v, 16, 1, &port, work, sizeof(work), scratch, 128);
    };
    auto root = [&]() { return kernel_root_open(&v, generation, page, sizeof(page)); };
    auto cleared = [&]() {
        for (auto b : page) if (b) return false;
        return !v.root.generation;
    };
    auto &tree = madrid_test_tree;

    // Default: no property, so the root image starts at the first userdata LBA.
    tree = {nullptr, 0, TestKernelHeader, true, false};
    file.rows = whole;
    file.count = 1;
    CHECK(open() && root() && !v.file.count && file.calls == 1 && madrid_root_blocks(&v, generation, 0) == 33);
    CHECK(madrid_overlay_test(&v, generation) == 3 && madrid_scsi_close(&v, generation));

    file.rows = rows;
    file.count = 5;
    tree = {table, used, TestKernelHeader, true, true};
    CHECK(open() && root() && v.file.count == 5 && v.file.rows == table+32 && !root());
    CHECK(file.calls == 2 && madrid_overlay_test(&v, generation) == 1);
    {
        using namespace rootfixture;
        IOService provider;
        auto *owner = madrid_roots_open(&provider, &v, generation);
        CHECK(owner && published == 2 && file.calls == 2);
        Result event{};
        IOStorageCompletion done{&event, complete, io};
        for (unsigned i = 0; i < 2; ++i) {
            for (unsigned at = 0; at < 33+2*i; ++at) {
                IOMemoryDescriptor buffer{output, 512, kIODirectionIn, false};
                CHECK(!clients[i]->doAsyncReadWrite(&buffer, at, 1, nullptr, &done) && !event.status);
                for (unsigned j = 0; j < 512; ++j) CHECK(output[j] == uint8_t((i ? 0x80 : 0x20)+at));
            }
            IOMemoryDescriptor buffer{output, 512, kIODirectionOut, false};
            bool locked_media = false;
            CHECK(clients[i]->doAsyncReadWrite(&buffer, 0, 1, nullptr, &done) == kIOReturnNotWritable);
            CHECK(!clients[i]->reportWriteProtection(&locked_media) && locked_media);
        }
        CHECK(event.calls == 33+35 && madrid_roots_close(&owner, generation) && idle());
        published = 0;
    }
    CHECK(madrid_scsi_close(&v, generation) && !v.file.count);

    // A table that cannot be used must stop the boot without touching userdata.
    auto refused = [&]() { return open() && !root() && !file.calls && !v.file.count && cleared(); };
    for (unsigned at = 0; at < used; ++at) {
        table[at] ^= 1;
        CHECK(refused());
        table[at] ^= 1;
    }
    const unsigned lengths[] = {0, 1, 32, used-12, used-1, used+12, 32 + 12*(MADRID_FILE_EXTENTS+1u)};
    for (unsigned bytes : lengths) {
        tree.bytes = bytes;
        CHECK(refused());
    }
    tree.bytes = used;
    tree.table = nullptr;
    CHECK(refused());
    tree.table = table;
    tree.chosen = false;
    CHECK(refused());
    // The page is also the sort index, so a table inside it cannot be used.
    tree.chosen = true;
    for (unsigned i = 0; i < used; ++i) page[i] = table[i];
    tree.table = page;
    CHECK(refused());
    tree.table = table;
    // A valid table for the wrong file never falls back to the start of userdata.
    file.blank = true;
    CHECK(open() && !root() && file.calls == 2 && v.file.count == 5 && cleared());
    CHECK(!root() && file.calls == 4 && v.file.count == 5);
    file.blank = false;
    CHECK(open() && root() && madrid_scsi_close(&v, generation));
    tree = {};
    return 0;
}
} // namespace

extern "C" const uint8_t *madrid_test_root_trace(unsigned index)
{
    return index < 2 && rootfixture::idle() ? transfers[index] : nullptr;
}

int madrid_ufs_test();
int madrid_storage_test()
{
    if (int failed = madrid_ufs_test()) return 1000 + failed;
    MadridStorage layout = {};
    MadridPageRead page = {};
    prepare();
    if (int failed = transport()) return failed;
    if (int failed = mapped()) return failed;
    if (int failed = owned()) return failed;
    if (int failed = handed_off()) return failed;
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
