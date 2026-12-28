// Use the same two client implementations with freestanding IOKit test doubles.
// Only the private queues access VirtIO MMIO. No hardware or XNU runtime is present.
#include "../RootFixture.h"

namespace lunfixture {
using rootfixture::MadridRootPair;
using rootfixture::madrid_roots_open;

struct IOService : rootfixture::IOService {
    NativeVirtioBlock *disk = nullptr;
    unsigned stops = 0, detaches = 0;
    void release() { if (!refs) rootfixture::invalid = true; else --refs; }
    void stop(IOService *) { ++stops; }
    void detach(IOService *) { ++detaches; }
};

alignas(16) static uint8_t workspace[20*MADRID_UFS_LBA + 128*sizeof(uint16_t)];
static bool busy;
static void *IOMallocData(size_t bytes)
{
    if (bytes != sizeof(workspace) || busy) return nullptr;
    busy = true;
    return workspace;
}
static void IOFreeData(void *p, size_t bytes)
{
    if (p != workspace || bytes != sizeof(workspace) || !busy) rootfixture::invalid = true;
    busy = false;
    memset(workspace, 0, sizeof(workspace));
}

#include "MadridLunBinding.cpp"

static bool read(IOService *media, uint64_t sector, void *out, uint32_t bytes)
{
    NativeVirtioBlock *disk = media->disk;
    if (!disk || disk->readSectors(sector, bytes) != kIOReturnSuccess) return false;
    memcpy(out, disk->transferMemory->getBytesNoCopy(), bytes);
    return true;
}

#ifdef MADRID_QEMU_OVERLAY
static bool write(IOService *media, uint64_t sector, const void *data, uint32_t bytes)
{
    NativeVirtioBlock *disk = media->disk;
    if (!disk || !data || !bytes || bytes > transferSize) return false;
    memcpy(disk->transferMemory->getBytesNoCopy(), data, bytes);
    return disk->writeSectors(sector, bytes) == kIOReturnSuccess;
}
#endif

static bool released(IOService *devices, IOService *nubs)
{
    for (unsigned i = 0; i < 2; i++) {
        if (devices[i].refs != 1 || nubs[i].refs != 1 || devices[i].stops != 1 || devices[i].detaches != 1)
            return false;
    }
    return rootfixture::idle() && !busy && !roots && !bus.generation && !volume.port.generation;
}

static bool exercise(NativeVirtioBlock **disks, uint8_t *page, uint8_t *result, bool &rejected)
{
    IOService nubs[2], devices[2];
    if (madrid_qemu_capture(&devices[0], &nubs[0], 1, read)) return false;
    for (unsigned n = 0; n < 2; n++) {
        unsigned i = 1-n;
        devices[i].disk = disks[i];
        MadridQemuWrite writer = nullptr;
#ifdef MADRID_QEMU_OVERLAY
        if (!disks[i]->readOnly) writer = write;
#endif
        if (!madrid_qemu_capture(&devices[i], &nubs[i], disks[i]->capacity, read, writer) ||
            madrid_qemu_capture(&devices[i], &nubs[i], disks[i]->capacity, read)) return false;
    }
    if (!madrid_qemu_publish(32, 2)) {
        rejected = true;
        return madrid_qemu_lun_stage == 3 && !rootfixture::published && released(devices, nubs);
    }
    if (madrid_qemu_publish(32, 2) || busy || rootfixture::published != 2 ||
        madrid_qemu_lun_stage != 5 || !roots) return false;
    if (!madrid_scsi_read(&volume, epoch, (257824761u-4870151u)/4, page, MADRID_STORAGE_PAGE)) return false;
    for (unsigned i = 0; i < MADRID_STORAGE_PAGE; i++) if (page[i]) return false;

    for (const Window &w : Windows) {
        auto *client = rootfixture::clients[w.disk];
        uint64_t last = 0;
        bool ro = false;
        if (!client || client->reportMaxValidBlock(&last) || last+1 != Sectors[w.disk] ||
            client->reportWriteProtection(&ro)) return false;
#ifdef MADRID_QEMU_OVERLAY
        if (ro || !client->properties[2] || !client->properties[3]) return false;
#else
        if (!ro || client->properties[2] || client->properties[3]) return false;
#endif
        rootfixture::IOMemoryDescriptor buffer{result, w.bytes, rootfixture::kIODirectionIn, false};
        rootfixture::Result status{};
        rootfixture::IOStorageCompletion done{&status, rootfixture::complete, rootfixture::io};
        if (client->doAsyncReadWrite(&buffer, w.first, w.bytes/512, nullptr, &done) ||
            status.calls != 1 || status.status != rootfixture::kIOReturnSuccess ||
            status.actual != w.bytes || crc32(result, w.bytes) != w.crc) return false;

        buffer.direction = rootfixture::kIODirectionOut;
#ifdef MADRID_QEMU_OVERLAY
        if (w.first != 31) continue;
        if (w.bytes != MADRID_STORAGE_PAGE || madrid_qemu_root_write(&volume, epoch+1, w.disk, w.first, result, w.bytes) ||
            madrid_qemu_root_write(&volume, epoch, 2, 0, result, w.bytes) ||
            madrid_qemu_root_write(&volume, epoch, w.disk, last, result, w.bytes) ||
            client->doAsyncReadWrite(&buffer, last, w.bytes/512, nullptr, &done) !=
                rootfixture::kIOReturnBadArgument || status.calls != 1) return false;
        buffer.shortWrite = true;
        if (client->doAsyncReadWrite(&buffer, w.first, w.bytes/512, nullptr, &done) || status.calls != 2 ||
            status.status != rootfixture::kIOReturnUnderrun || status.actual) return false;
        buffer.shortWrite = false;
        // The 16 KiB request starts one sector before the page boundary.
        for (unsigned pass = 0; pass < 2; ++pass) {
            for (unsigned j = 0; j < w.bytes; ++j) result[j] ^= 0x5a;
            const uint32_t expected = crc32(result, w.bytes);
            if ((expected == w.crc) != (pass == 1)) return false;
            for (unsigned op = 0; op < 2; ++op) {
                buffer.direction = op ? rootfixture::kIODirectionIn : rootfixture::kIODirectionOut;
                if (op) memset(result, 0, w.bytes);
                if (client->doAsyncReadWrite(&buffer, w.first, w.bytes/512, nullptr, &done) ||
                    status.calls != 3+pass*2+op || status.status != rootfixture::kIOReturnSuccess ||
                    status.actual != w.bytes) return false;
            }
            if (crc32(result, w.bytes) != expected) return false;
        }
#else
        if (client->doAsyncReadWrite(&buffer, w.first, w.bytes/512, nullptr, &done) !=
            rootfixture::kIOReturnNotWritable || status.calls != 1) return false;
#endif
    }
    if (!rootfixture::madrid_roots_close(&roots, epoch) || roots || !madrid_scsi_close(&volume, epoch)) return false;
    shutdownUnits();
    if (madrid_qemu_root_writable() || madrid_qemu_root_write(&volume, epoch, 0, 0, result, 512)) return false;
    return released(devices, nubs);
}
} // namespace lunfixture
