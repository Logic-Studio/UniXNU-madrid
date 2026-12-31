// Separate arm64e IOStorageFamily client. No controller discovery or MMIO.
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOKitKeys.h>
#include "MadridRootDevice.h"

#ifdef MADRID_WHOLE_LUNS
extern "C" void madrid_qemu_wait_systemos(IOService *window);
#endif

#ifdef MADRID_QEMU_OVERLAY
// Only the isolated test kernel links these endpoints. The device build
// retains the read-only SCSI contract and has no write transport.
extern "C" bool madrid_qemu_root_writable(void);
extern "C" bool madrid_qemu_root_write(MadridScsiVolume *, uint64_t, unsigned, uint64_t, const void *, unsigned);
#endif

#if defined(__arm64e__)
static_assert(sizeof(IOBlockStorageDevice) == 144 && alignof(IOBlockStorageDevice) == 8,
              "V57AP IOBlockStorageDevice layout");
#endif

class MadridRootDevice;
static constexpr unsigned pageBytes = MADRID_STORAGE_PAGE;
static constexpr unsigned maxBlocks = pageBytes / MADRID_ROOT_BLOCK;

// Both media share the same SCSI channel. The pair outlives the last client,
// including references retained by IOStorageFamily after termination.
class MadridRootPair : public OSObject {
    OSDeclareDefaultStructors(MadridRootPair)
    IOLock *mutex = nullptr;
    uint8_t *scratch = nullptr;
    MadridScsiVolume *source = nullptr;
    MadridRootDevice *media[2]{};
    uint64_t generation = 0;

public:
    bool prepare(IOService *provider, MadridScsiVolume *volume, uint64_t epoch);
    bool shutdown(uint64_t epoch);
    bool present(unsigned index, UInt64 blocks);
    IOReturn transfer(unsigned index, UInt64 blocks, UInt64 block, unsigned bytes, IOMemoryDescriptor *output);
    void free() override;
};

class MadridRootDevice : public IOBlockStorageDevice {
    OSDeclareDefaultStructors(MadridRootDevice)
    MadridRootPair *pair = nullptr;
    unsigned window = 0;
    UInt64 blocks = 0;

public:
    bool prepare(MadridRootPair *parent, IOService *controller, unsigned index, UInt64 count);
    void free() override;
    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    char *getVendorString() override { static char value[] = "Xiaomi"; return value; }
    char *getProductString() override {
        static char os[] = "Madrid OS", system[] = "Madrid SystemOS";
        return window ? system : os;
    }
    char *getRevisionString() override { static char value[] = "24A446"; return value; }
    char *getAdditionalDeviceInfoString() override {
#ifdef MADRID_QEMU_OVERLAY
        static char overlay[] = "QEMU overlay";
        if (madrid_qemu_root_writable()) return overlay;
#endif
        static char value[] = "Read-only";
        return value;
    }
    IOReturn reportBlockSize(UInt64 *size) override {
        if (!size) return kIOReturnBadArgument;
        *size = MADRID_ROOT_BLOCK;
        return kIOReturnSuccess;
    }
    IOReturn reportEjectability(bool *flag) override { return reportRemovability(flag); }
    IOReturn reportRemovability(bool *flag) override {
        if (!flag) return kIOReturnBadArgument;
        *flag = false;
        return kIOReturnSuccess;
    }
    IOReturn reportWriteProtection(bool *flag) override {
        if (!flag) return kIOReturnBadArgument;
#ifdef MADRID_QEMU_OVERLAY
        *flag = !madrid_qemu_root_writable();
#else
        *flag = true;
#endif
        return kIOReturnSuccess;
    }
    IOReturn reportMaxValidBlock(UInt64 *last) override {
        if (!last || !blocks) return kIOReturnBadArgument;
        *last = blocks - 1;
        return kIOReturnSuccess;
    }
    IOReturn reportMediaState(bool *online, bool *changed) override {
        if (!online) return kIOReturnBadArgument;
        *online = pair && pair->present(window, blocks);
        if (changed) *changed = false;
        return kIOReturnSuccess;
    }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *, UInt64, UInt64,
                              IOStorageAttributes *, IOStorageCompletion *) override;
};

OSDefineMetaClassAndStructors(MadridRootPair, OSObject)
OSDefineMetaClassAndStructors(MadridRootDevice, IOBlockStorageDevice)

bool MadridRootDevice::prepare(MadridRootPair *parent, IOService *controller, unsigned index, UInt64 count)
{
    if (!init(nullptr) || !setProperty(kIOMaximumBlockCountReadKey, maxBlocks, 32) ||
        !setProperty(kIOMaximumByteCountReadKey, pageBytes, 32)) return false;
#ifdef MADRID_QEMU_OVERLAY
    if (madrid_qemu_root_writable() && (!setProperty(kIOMaximumBlockCountWriteKey, maxBlocks, 32) ||
        !setProperty(kIOMaximumByteCountWriteKey, pageBytes, 32))) return false;
#endif
    parent->retain();
    pair = parent;
    window = index;
    blocks = count;
    if (!attach(controller)) return false;
    if (start(controller)) return true;
    detach(controller);
    return false;
}

void MadridRootDevice::free()
{
    if (pair) pair->release();
    IOBlockStorageDevice::free();
}

bool MadridRootPair::prepare(IOService *provider, MadridScsiVolume *volume, uint64_t epoch)
{
    uint64_t count[] = {madrid_root_blocks(volume, epoch, 0), madrid_root_blocks(volume, epoch, 1)};
    if (!count[0] || !count[1] || !init()) return false;
#ifdef MADRID_QEMU_OVERLAY
    // The overlay writer assumes a root at the start of userdata, not a mapped file.
    if (volume->file.count && madrid_qemu_root_writable()) return false;
#endif
    generation = epoch;
    mutex = IOLockAlloc();
    if (!mutex) return false;
    scratch = static_cast<uint8_t *>(IOMallocData(2 * pageBytes));
    if (!scratch) return false;
    source = volume;
    for (unsigned i = 0; i < 2; ++i) {
        auto *client = new MadridRootDevice;
        if (!client || !client->prepare(this, provider, i, count[i])) {
            if (client) client->release();
            // No publication has occurred. Balance each successful start
            // directly, without relying on asynchronous termination.
            if (media[0]) {
                media[0]->stop(provider);
                media[0]->detach(provider);
                media[0]->release();
                media[0] = nullptr;
            }
            source = nullptr;
            return false;
        }
        media[i] = client;
    }
    // Finish both starts before publishing either client. IOFindBSDRoot can
    // return as soon as OS matches, before the other container is discovered.
    media[MADRID_ROOT_SYSTEM_OS]->registerService();
#ifdef MADRID_WHOLE_LUNS
    madrid_qemu_wait_systemos(media[MADRID_ROOT_SYSTEM_OS]);
#endif
    media[MADRID_ROOT_OS]->registerService();
    return true;
}

bool MadridRootPair::present(unsigned index, UInt64 blocks)
{
    IOLockLock(mutex);
    bool present = blocks && madrid_root_blocks(source, generation, index) == blocks;
    IOLockUnlock(mutex);
    return present;
}

IOReturn MadridRootPair::transfer(unsigned index, UInt64 blocks, UInt64 block, unsigned bytes,
                                  IOMemoryDescriptor *output)
{
    IOLockLock(mutex);
    IOReturn status = kIOReturnNoMedia;
    if (madrid_root_blocks(source, generation, index) == blocks) {
#ifdef MADRID_QEMU_OVERLAY
        if (output->getDirection() == kIODirectionOut) {
            if (output->readBytes(0, scratch, bytes) != bytes) status = kIOReturnUnderrun;
            else status = madrid_qemu_root_write(source, generation, index, block, scratch, bytes)
                              ? kIOReturnSuccess : kIOReturnIOError;
        } else
#endif
        if (!madrid_root_read(source, generation, index, block, scratch, bytes, scratch+pageBytes, pageBytes))
            status = kIOReturnIOError;
        else
            status = output->writeBytes(0, scratch, bytes) == bytes ? kIOReturnSuccess : kIOReturnUnderrun;
        for (unsigned i = 0; i < bytes; ++i) scratch[i] = 0;
    }
    IOLockUnlock(mutex);
    return status;
}

IOReturn MadridRootDevice::doAsyncReadWrite(IOMemoryDescriptor *output, UInt64 block, UInt64 count,
                                           IOStorageAttributes *, IOStorageCompletion *completion)
{
    // IOBlockStorageDriver completes rejected requests itself. Once accepted,
    // return success and report precisely one result after releasing the lock.
    if (!pair || !output || !completion || !completion->action) return kIOReturnBadArgument;
    if (output->getDirection() != kIODirectionIn) {
#ifdef MADRID_QEMU_OVERLAY
        if (output->getDirection() != kIODirectionOut || !madrid_qemu_root_writable())
#endif
            return kIOReturnNotWritable;
    }
    if (!count || count > maxBlocks || block >= blocks || count > blocks-block ||
        output->getLength() != count*MADRID_ROOT_BLOCK) return kIOReturnBadArgument;
    unsigned bytes = static_cast<unsigned>(count * MADRID_ROOT_BLOCK);
    IOReturn status = pair->transfer(window, blocks, block, bytes, output);
    completion->action(completion->target, completion->parameter, status, status == kIOReturnSuccess ? bytes : 0);
    return kIOReturnSuccess;
}

bool MadridRootPair::shutdown(uint64_t epoch)
{
    if (!epoch || generation != epoch || !mutex) return false;
    IOLockLock(mutex);
    source = nullptr;
    IOLockUnlock(mutex);
    for (auto &client : media) {
        if (!client) continue;
        if (!client->terminate()) continue;
        client->release();
        client = nullptr;
    }
    return !media[0] && !media[1];
}

void MadridRootPair::free()
{
    if (scratch) IOFreeData(scratch, 2 * pageBytes);
    if (mutex) IOLockFree(mutex);
    OSObject::free();
}

extern "C" MadridRootPair *madrid_roots_open(IOService *provider, MadridScsiVolume *volume, uint64_t epoch)
{
    if (!provider || !volume || !epoch) return nullptr;
    auto *pair = new MadridRootPair;
    if (pair && !pair->prepare(provider, volume, epoch)) {
        pair->release();
        return nullptr;
    }
    return pair;
}

extern "C" bool madrid_roots_close(MadridRootPair **owner, uint64_t epoch)
{
    if (!owner || !*owner || !(*owner)->shutdown(epoch)) return false;
    (*owner)->release();
    *owner = nullptr;
    return true;
}
