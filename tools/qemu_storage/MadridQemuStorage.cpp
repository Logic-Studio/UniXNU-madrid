// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU-only late registration of the upstream read-only block transport.
// See UniXNU's build-sheng-source-storage.py and sheng/package/SourceStorage.cpp.
#include <IOKit/IOCatalogue.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/IORegistryEntry.h>
#include <kern/thread.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSString.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include <string.h>

static_assert(sizeof(IOBlockStorageDevice) == 144, "D93AP block base changed");
static_assert(sizeof(IOService) == 136, "D93AP service base changed");

extern kmod_info_t g_kernel_kmod_info;
extern "C" {
void madrid_base_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
void madrid_block_init(void) __asm__("__GLOBAL__sub_I_NativeVirtioBlock.cpp");
void madrid_qemu_storage_start(void);
void madrid_qemu_aes_start(void);
extern volatile uint32_t madrid_qemu_aes_phase;
bool native_source_root_policies_load(void);
bool madrid_userdata_begin(IOService *);
bool madrid_userdata_system(IORegistryEntry *);
bool madrid_userdata_publish_os(void);
extern uint64_t verified_root_policy_count;
// No UFS driver is linked on virt. The optional provider's -1 result means
// "not a UFS window", so only the verified VirtIO ancestor can authenticate.
int native_ufs_block_authenticates(IOService *, const char *, uint8_t *);
int native_ufs_block_authenticates(IOService *, const char *, uint8_t *) { return -1; }
const OSMetaClass *madrid_block_parent(void);
volatile uint32_t madrid_qemu_storage_phase = 0;
volatile uint32_t madrid_qemu_storage_error = 0;
}

static const OSMetaClass *originalBase;
static bool singleContainer;

extern "C" const OSMetaClass *madrid_block_parent(void)
{
    if (!originalBase) panic("Madrid storage initialized before IOStorageFamily");
    return originalBase;
}

static bool isVirt()
{
    IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
    if (!root) return false;
    OSData *compatible = OSDynamicCast(OSData, root->getProperty("compatible"));
    const char virt[] = "linux,dummy-virt";
    bool match = compatible && compatible->getLength() == sizeof(virt) &&
        !memcmp(compatible->getBytesNoCopy(), virt, sizeof(virt));
    root->release();
    return match;
}

static OSDictionary *transportMatch(uint64_t offset)
{
    const uint64_t range[] = {offset, 0x200};
    const char compatible[] = "virtio,mmio";
    OSDictionary *match = IOService::serviceMatching("IOPlatformDevice");
    OSDictionary *properties = OSDictionary::withCapacity(2);
    OSData *reg = OSData::withBytes(range, sizeof(range));
    OSData *type = OSData::withBytes(compatible, sizeof(compatible));
    bool ok = match && properties && reg && type && properties->setObject("reg", reg) &&
        properties->setObject("compatible", type) && match->setObject("IOPropertyMatch", properties);
    OSSafeReleaseNULL(type);
    OSSafeReleaseNULL(reg);
    OSSafeReleaseNULL(properties);
    if (!ok) OSSafeReleaseNULL(match);
    return match;
}

static bool publishTransport(uint64_t offset)
{
    OSArray *drivers = OSArray::withCapacity(1);
    OSDictionary *personality = transportMatch(offset);
    const OSSymbol *name = OSSymbol::withCString("NativeVirtioBlock");
    OSNumber *score = OSNumber::withNumber(1000U, 32);
    bool ok = drivers && personality && name && score &&
        personality->setObject("IOClass", name) && personality->setObject("IOProbeScore", score) &&
        drivers->setObject(personality) && gIOCatalogue->addDrivers(drivers, true);
    OSSafeReleaseNULL(score);
    OSSafeReleaseNULL(name);
    OSSafeReleaseNULL(personality);
    OSSafeReleaseNULL(drivers);
    return ok;
}

static bool startContainer(uint64_t offset)
{
    OSDictionary *match = transportMatch(offset);
    IOService *provider = match ? IOService::waitForMatchingService(match, 30000000000ULL) : nullptr;
    OSIterator *all = provider ? IOService::getMatchingServices(match) : nullptr;
    bool unique = all && all->getNextObject() == provider && !all->getNextObject() && all->isValid();
    OSSafeReleaseNULL(all);
    OSSafeReleaseNULL(match);
    bool ok = unique && !provider->isInactive() && madrid_userdata_begin(provider);
    OSSafeReleaseNULL(provider);
    return ok;
}

// The sheng publisher waits for the signed SystemOS window before starting OS.
// On virt, match the actual block ancestor and its own platform provider.
// Never use the root audit API to probe a secondary volume.
static uint64_t slotOffset(uint32_t slot)
{
    return 0x02000000ULL + slot * 0x200ULL;
}

static bool matchesProperty(IORegistryEntry *entry, const char *key, const void *expected, size_t size)
{
    OSObject *property = entry->copyProperty(key);
    OSData *data = OSDynamicCast(OSData, property);
    bool ok = data && data->getLength() == size && !memcmp(data->getBytesNoCopy(), expected, size);
    OSSafeReleaseNULL(property);
    return ok;
}

static bool isWindow(IOService *media, uint32_t slot)
{
    IORegistryIterator *parents = IORegistryIterator::iterateOver(
        media, gIOServicePlane, kIORegistryIterateRecursively | kIORegistryIterateParents);
    if (!parents) return false;
    bool found = false;
    bool complete = false;
    for (unsigned n = 0; n < 256 && parents->isValid(); ++n) {
        IORegistryEntry *entry = parents->getNextObject();
        if (!entry) {
            complete = parents->isValid();
            break;
        }
        if (!entry->metaCast("NativeVirtioBlock")) continue;
        if (found || (singleContainer && !madrid_userdata_system(entry))) break;
        IORegistryEntry *provider = entry->copyParentEntry(gIOServicePlane);
        const uint64_t range[] = {slotOffset(slot), 0x200};
        const char type[] = "virtio,mmio";
        found = provider && provider->metaCast("IOPlatformDevice") &&
                matchesProperty(provider, "reg", range, sizeof(range)) &&
                matchesProperty(provider, "compatible", type, sizeof(type));
        OSSafeReleaseNULL(provider);
        if (!found) break;
    }
    parents->release();
    return found && complete;
}

extern "C" __attribute__((noinline)) void
madrid_qemu_systemos_checkpoint(IOService *media, uint32_t slot, uint32_t error)
{
    __asm__ volatile("" : : "r"(media), "r"(slot), "r"(error) : "memory");
}

static void publishAfterSystemOS(void *argument, wait_result_t)
{
    const uint32_t slot = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(argument));
    if (singleContainer && !startContainer(slotOffset(slot))) {
        madrid_qemu_storage_error = 9;
        madrid_qemu_systemos_checkpoint(nullptr, slot, 9);
        return;
    }
    OSDictionary *matching = IOService::serviceMatching("IOMedia");
    OSDictionary *fields = OSDictionary::withCapacity(1);
    OSString *uuid = OSString::withCString(MADRID_SYSTEMOS_UUID);
    bool ok = matching && fields && uuid && fields->setObject("UUID", uuid) &&
              matching->setObject("IOPropertyMatch", fields);
    OSSafeReleaseNULL(uuid);
    OSSafeReleaseNULL(fields);
    // This thread must not hold up bsd_init's APFS load on the boot thread.
    IOService *media = ok ? IOService::waitForMatchingService(matching, 30000000000ULL) : nullptr;
    OSIterator *all = media ? IOService::getMatchingServices(matching) : nullptr;
    OSSafeReleaseNULL(matching);
    uint32_t error = 0;
    if (!ok) error = 1;
    else if (!media) error = 2;
    else if (!all || all->getNextObject() != media || all->getNextObject() || !all->isValid()) error = 3;
    else if (!isWindow(media, slot)) error = 4;
    else if (media->isInactive() || !(media->getState() & kIOServiceMatchedState)) error = 5;
    OSSafeReleaseNULL(all);
    madrid_qemu_systemos_checkpoint(media, slot, error);
    if (!error) {
        bool published = singleContainer ? madrid_userdata_publish_os() :
                          publishTransport(slotOffset(slot == 30 ? 31 : 30));
        if (published) madrid_qemu_storage_phase = 6;
        else error = 6;
    }
    if (error) {
        madrid_qemu_storage_error = error;
        IOLog("Madrid: SystemOS publication error %u on slot %u\n", error, slot);
    }
    OSSafeReleaseNULL(media);
}

extern "C" void madrid_qemu_storage_start(void)
{
    if (madrid_qemu_storage_phase || !isVirt()) return;
    uint32_t aes = 0;
    if (PE_parse_boot_argn("madrid-qemu-aes", &aes, sizeof(aes)) && aes == 1) {
        madrid_qemu_aes_start();
    }
    uint32_t enabled = 0;
    if (!PE_parse_boot_argn("madrid-qemu-block", &enabled, sizeof(enabled)) || enabled != 1) return;
    madrid_qemu_storage_phase = 1;
    if (madrid_qemu_aes_phase != 6) return;
    madrid_qemu_storage_phase = 2;
    OSReturn status = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
    madrid_qemu_storage_error = static_cast<uint32_t>(status);
    if (status != kOSReturnSuccess) return;
    madrid_qemu_storage_phase = 3;
    const OSSymbol *name = OSSymbol::withCString("IOBlockStorageDevice");
    if (!name) return;
    originalBase = OSMetaClass::getMetaClassWithName(name);
    name->release();
    if (!originalBase || originalBase->getClassSize() != sizeof(IOBlockStorageDevice)) return;
    madrid_qemu_storage_phase = 4;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return;
    madrid_base_init();
    madrid_block_init();
    status = OSMetaClass::postModLoad(handle);
    madrid_qemu_storage_error = static_cast<uint32_t>(status);
    if (status != kOSReturnSuccess) return;
    madrid_qemu_storage_phase = 5;
    // This is catalogue acceptance only. Use the driver's own first-read
    // checkpoint, device registers and backend counters to assess I/O.
    if (!native_source_root_policies_load() || verified_root_policy_count != 2) return;
    uint32_t slot = 0, image = 0;
    bool ordered = PE_parse_boot_argn("madrid-qemu-sys", &slot, sizeof(slot));
    if (PE_parse_boot_argn("madrid-qemu-img", &image, sizeof(image))) {
        if (image != 1 || !ordered || slot != 31) {
            madrid_qemu_storage_error = 10;
            return;
        }
        singleContainer = true;
    }
    if (!ordered) {
        if (publishTransport(slotOffset(30)) && publishTransport(slotOffset(31))) madrid_qemu_storage_phase = 6;
        return;
    }
    if ((slot != 30 && slot != 31) || (!singleContainer && !publishTransport(slotOffset(slot)))) {
        madrid_qemu_storage_error = 7;
        return;
    }
    thread_t worker = nullptr;
    if (kernel_thread_start(publishAfterSystemOS,
                            reinterpret_cast<void *>(static_cast<uintptr_t>(slot)), &worker) != KERN_SUCCESS) {
        madrid_qemu_storage_error = 8;
        return;
    }
    thread_deallocate(worker);
}
