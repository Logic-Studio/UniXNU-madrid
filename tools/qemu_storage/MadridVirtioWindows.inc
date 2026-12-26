// SPDX-License-Identifier: BSD-2-Clause-Patent
// Included only in the staged, verified NativeVirtioBlock translation unit.
// One private queue and two published read-only, independently verified media.
#if !NATIVE_VERIFIED_BLOCK || !NATIVE_VERIFIED_BLOCK_MULTI_POLICY || !NATIVE_VERIFIED_POLICY_HANDOFF
#error The Madrid window transport requires both original verification policies
#endif

extern "C" {
volatile uint64_t madrid_userdata_capacity;
volatile uint64_t madrid_userdata_offset[2];
volatile uint64_t madrid_userdata_requests[2];
volatile uint64_t madrid_userdata_bytes[2];
volatile uint32_t madrid_userdata_header_verified;
unsigned char madrid_userdata_header_sha256[32];
}

IOReturn NativeVirtioBlock::readWindow(uint64_t sector, uint32_t bytes)
{
    uint64_t physical;
    if (!transport || role > 1 || transport->transport ||
        !MadridLayout::translate(window, transport->capacity * 512, sector, bytes, physical))
        return kIOReturnBadArgument;
    // The caller keeps this window's lock while verifying its own snapshot
    // and copying verified bytes out. Never expose the queue's DMA buffer.
    IOLockLock(transport->gate);
    IOReturn status = transport->readRawSectors(physical, bytes);
    if (status == kIOReturnSuccess) {
        memcpy(transferMemory->getBytesNoCopy(), transport->transferMemory->getBytesNoCopy(), bytes);
        __atomic_fetch_add(&madrid_userdata_requests[role], 1, __ATOMIC_RELAXED);
        __atomic_fetch_add(&madrid_userdata_bytes[role], bytes, __ATOMIC_RELAXED);
    }
    IOLockUnlock(transport->gate);
    return status;
}

class MadridVirtioWindows {
    NativeVirtioBlock *queue;
    NativeVirtioBlock *blocks[2];
    IOService *controller;
    MadridLayout::Window windows[2];

    bool header()
    {
        if (queue->readRawSectors(0, 4096) != kIOReturnSuccess) return false;
        auto *bytes = static_cast<uint8_t *>(IOMalloc(4096));
        if (!bytes) return false;
        memcpy(bytes, queue->transferMemory->getBytesNoCopy(), 4096);
        SHA256_CTX hash;
        uint8_t prefix[32];
        SHA256_Init(&hash);
        SHA256_Update(&hash, bytes, 4064);
        SHA256_Final(prefix, &hash);
        SHA256_Init(&hash);
        SHA256_Update(&hash, bytes, 4096);
        SHA256_Final(madrid_userdata_header_sha256, &hash);
        uint64_t size = queue->capacity * 512;
        bool ok = MadridLayout::parse(bytes, 4096, size, madridProfile,
                                      madrid_userdata_header_sha256, prefix, windows);
        IOFree(bytes, 4096);
        if (!ok) return false;
        madrid_userdata_capacity = size;
        for (unsigned i = 0; i < 2; ++i) madrid_userdata_offset[i] = windows[i].offset;
        madrid_userdata_header_verified = 1;
        return true;
    }

    bool publish(unsigned index)
    {
        if (!controller || !queue || !madrid_userdata_header_verified || index > 1 || blocks[index])
            return false;
        auto *device = new NativeVirtioBlock;
        if (!device) return false;
        if (!device->init(nullptr)) {
            device->release();
            return false;
        }
        queue->retain();
        device->transport = queue;
        device->window = windows[index];
        device->role = index;
        device->capacity = windows[index].bytes / 512;
        device->mapping = queue->mapping;
        device->mapping->retain();
        device->gate = IOLockAlloc();
        device->transferMemory = IOBufferMemoryDescriptor::inTaskWithOptions(
            kernel_task, static_cast<IOOptionBits>(kIODirectionInOut), transferSize, 4096);
        if (!device->gate || !device->transferMemory || !device->attach(controller)) {
            device->release();
            return false;
        }
        // start() still checks the signed per-window policy, its volume UUID,
        // and sector zero before the ordinary IOService registration.
        if (!device->start(controller)) {
            device->detach(controller);
            device->release();
            return false;
        }
        blocks[index] = device;
        return true;
    }

public:
    bool begin(IOService *provider)
    {
        if (!provider || queue || controller || verified_root_policy_count != 2) return false;
        // No attach, start or registerService on the physical container.
        // Only the two independently checked subdevices are published.
        queue = new NativeVirtioBlock;
        if (!queue) return false;
        if (!queue->init(nullptr) || !queue->openTransport(provider) || !header()) {
            OSSafeReleaseNULL(queue);
            return false;
        }
        provider->retain();
        controller = provider;
        if (!publish(1)) {
            OSSafeReleaseNULL(controller);
            OSSafeReleaseNULL(queue);
            return false;
        }
        return true;
    }
    bool system(IORegistryEntry *entry) const
    {
        return entry && entry == blocks[1];
    }
    bool publishOS()
    {
        return blocks[1] && publish(0);
    }
};

// This boot-only publisher retains its provider and every started window for
// the VM lifetime. An asynchronous client may own I/O even on a later timeout.
static MadridVirtioWindows madridWindows = {};
extern "C" bool madrid_userdata_begin(IOService *provider) { return madridWindows.begin(provider); }
extern "C" bool madrid_userdata_system(IORegistryEntry *entry) { return madridWindows.system(entry); }
extern "C" bool madrid_userdata_publish_os(void) { return madridWindows.publishOS(); }
