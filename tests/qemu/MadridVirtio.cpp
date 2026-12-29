// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU virt only. The source driver probes coherent VirtIO MMIO nubs, with
// writable overlays or read-only controls. IOStorageFamily handles publication.
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOService.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/libkern.h>
#include <mach/kmod.h>

static_assert(sizeof(IOBlockStorageDevice) == 144, "V57AP IOStorageFamily layout");
extern kmod_info_t g_kernel_kmod_info;
extern "C" void initQemuBase(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
extern "C" void initQemuDriver(void) __asm__("__GLOBAL__sub_I_NativeVirtioBlock.cpp");
#if DEVELOPMENT || DEBUG
#include "MadridVirtioServices.h"
#endif
#ifdef MADRID_WHOLE_LUNS
#include "MadridLunBinding.h"
extern "C" void initQemuRoots(void) __asm__("__GLOBAL__sub_I_MadridRootDevice.cpp");
#endif

extern "C" {
volatile uint32_t madrid_qemu_storage_stage;
volatile uint32_t madrid_qemu_storage_nubs;
volatile uint32_t madrid_qemu_storage_disks;
volatile uint32_t madrid_qemu_storage_error;
const OSMetaClass *madrid_qemu_storage_parent(void);
void madrid_qemu_storage_start(void);
}
static const OSMetaClass *originalBase;

#ifdef MADRID_WHOLE_LUNS
extern "C" {
volatile uint32_t madrid_qemu_systemos_stage;

// Observe a published APFS volume under this window before root matching.
// A timeout only records missing media. XNU still decides mount and trust.
void madrid_qemu_wait_systemos(IOService *window)
{
    madrid_qemu_systemos_stage = 1;
    OSDictionary *match = IOService::serviceMatching("IOMedia");
    OSDictionary *props = OSDictionary::withCapacity(1);
    OSString *uuid = OSString::withCString(MADRID_SYSTEMOS_UUID);
    if (match && props && uuid && props->setObject("UUID", uuid) && match->setObject("IOPropertyMatch", props)) {
        madrid_qemu_systemos_stage = 2;
        IORegistryEntry *entry = IOService::waitForMatchingService(match, 5000000000ULL);
        if (entry) madrid_qemu_systemos_stage = 3;
        // copyParentEntry retains its result. Drop each reference exactly
        // once, even when an unrelated device publishes the same UUID.
        for (unsigned depth = 0; entry && depth < 32; ++depth) {
            if (entry == window) {
                madrid_qemu_systemos_stage = 4;
                break;
            }
            IORegistryEntry *parent = entry->copyParentEntry(gIOServicePlane);
            entry->release();
            entry = parent;
        }
        OSSafeReleaseNULL(entry);
    }
    OSSafeReleaseNULL(uuid);
    OSSafeReleaseNULL(props);
    OSSafeReleaseNULL(match);
}
}
#endif

extern "C" const OSMetaClass *madrid_qemu_storage_parent(void)
{
    if (!originalBase) panic("Madrid QEMU premature storage registration");
    return originalBase;
}

static bool property(IORegistryEntry *entry, const char *key, const char *value, unsigned length)
{
    OSData *data = entry ? OSDynamicCast(OSData, entry->getProperty(key)) : nullptr;
    return data && data->getLength() == length && !memcmp(data->getBytesNoCopy(), value, length);
}

static bool loadFamily(const char *identifier)
{
    OSReturn status = OSKextLoadKextWithIdentifier(identifier);
    madrid_qemu_storage_error = static_cast<uint32_t>(status);
    return status == kOSReturnSuccess;
}

static bool startTransport(IOService *nub)
{
    OSObject *object = OSMetaClass::allocClassWithName("NativeVirtioBlock");
    IOService *disk = OSDynamicCast(IOService, object);
    bool ready = false;
    if (disk && disk->init() && disk->attach(nub)) {
        SInt32 score = 0;
        ready = disk->probe(nub, &score) == disk && disk->start(nub);
        if (!ready) disk->detach(nub);
    }
    OSSafeReleaseNULL(object);
    return ready;
}

// Called once after publication of IOBSD, before normal IOFindBSDRoot matching.
// No root selection, root authentication or volume contents are changed here.
extern "C" void madrid_qemu_storage_start(void)
{
    if (madrid_qemu_storage_stage) return;
    madrid_qemu_storage_stage = 1;
    IORegistryEntry *bus = IORegistryEntry::fromPath("/arm-io", gIODTPlane);
    const bool virt = property(bus, "device_type", "qemu-virt", sizeof("qemu-virt"));
    OSSafeReleaseNULL(bus);
    if (!virt) return;
    madrid_qemu_storage_stage = 2;
    if (!loadFamily("com.apple.iokit.IOStorageFamily")) return;
    madrid_qemu_storage_stage = 3;
    const OSSymbol *symbol = OSSymbol::withCString("IOBlockStorageDevice");
    originalBase = symbol ? OSMetaClass::getMetaClassWithName(symbol) : nullptr;
    if (symbol) symbol->release();
    if (!originalBase || originalBase->getClassSize() != sizeof(IOBlockStorageDevice)) return;
    madrid_qemu_storage_stage = 4;
    if (!loadFamily("com.apple.filesystems.apfs")) return;
    madrid_qemu_storage_stage = 5;
    void *token = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!token) return;
    initQemuBase();
    initQemuDriver();
#ifdef MADRID_WHOLE_LUNS
    initQemuRoots();
#endif
    OSReturn status = OSMetaClass::postModLoad(token);
    madrid_qemu_storage_error = static_cast<uint32_t>(status);
    if (status != kOSReturnSuccess) return;
    madrid_qemu_storage_stage = 6;
    OSDictionary *matching = IOService::serviceMatching("IOPlatformDevice");
    OSIterator *iter = matching ? IOService::getMatchingServices(matching) : nullptr;
    OSSafeReleaseNULL(matching);
    if (!iter) return;
    while (OSObject *object = iter->getNextObject()) {
        IOService *nub = OSDynamicCast(IOService, object);
        if (!property(nub, "compatible", "virtio,mmio", sizeof("virtio,mmio")) ||
            !nub->getProperty("dma-coherent")) continue;
        madrid_qemu_storage_nubs = madrid_qemu_storage_nubs + 1;
        if (startTransport(nub)) madrid_qemu_storage_disks = madrid_qemu_storage_disks + 1;
#if DEVELOPMENT || DEBUG
        // Both layouts use the same MMIO bus. Only non-block devices enter MadridIO.
        else MadridIO::probe(nub);
#endif
    }
    iter->release();
#if DEVELOPMENT || DEBUG
    MadridIO::observeInput();
#endif
#ifdef MADRID_WHOLE_LUNS
    if (!madrid_qemu_publish(madrid_qemu_storage_nubs, madrid_qemu_storage_disks)) return;
#endif
    madrid_qemu_storage_stage = 7;
}
