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
        if (!madrid_qemu_capture(&devices[i], &nubs[i], disks[i]->capacity, read) ||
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
            client->reportWriteProtection(&ro) || !ro) return false;
        rootfixture::IOMemoryDescriptor buffer{result, w.bytes, rootfixture::kIODirectionIn, false};
        rootfixture::Result status{};
        rootfixture::IOStorageCompletion done{&status, rootfixture::complete, rootfixture::io};
        if (client->doAsyncReadWrite(&buffer, w.first, w.bytes/512, nullptr, &done) ||
            status.calls != 1 || status.status != rootfixture::kIOReturnSuccess ||
            status.actual != w.bytes || crc32(result, w.bytes) != w.crc) return false;

        buffer.direction = rootfixture::kIODirectionOut;
        if (client->doAsyncReadWrite(&buffer, w.first, w.bytes/512, nullptr, &done) !=
            rootfixture::kIOReturnNotWritable || status.calls != 1) return false;
    }
    if (!rootfixture::madrid_roots_close(&roots, epoch) || roots || !madrid_scsi_close(&volume, epoch)) return false;
    shutdownUnits();
    return released(devices, nubs);
}
} // namespace lunfixture
