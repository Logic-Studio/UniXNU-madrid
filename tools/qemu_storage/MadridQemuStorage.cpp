// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU-only late registration of the upstream read-only block transport.
// See UniXNU's build-sheng-source-storage.py and sheng/package/SourceStorage.cpp.
#include <IOKit/IOCatalogue.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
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
#ifdef MADRID_VERIFIED_ROOT
bool native_source_root_policies_load(void);
extern uint64_t verified_root_policy_count;
// No UFS driver is linked on virt. The optional provider's -1 result means
// "not a UFS window", so only the verified VirtIO ancestor can authenticate.
int native_ufs_block_authenticates(IOService *, const char *, uint8_t *);
int native_ufs_block_authenticates(IOService *, const char *, uint8_t *) { return -1; }
#endif
const OSMetaClass *madrid_block_parent(void);
volatile uint32_t madrid_qemu_storage_phase = 0;
volatile uint32_t madrid_qemu_storage_error = 0;
}

static const OSMetaClass *originalBase;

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

#ifdef MADRID_VERIFIED_ROOT
static bool publishTransport(uint64_t offset)
{
#else
// Retain the parameterless entry used by the original single-device observer.
static bool publishTransport()
{
    constexpr uint64_t offset = 0x02003e00;
#endif
    // Last two virtio-mmio slots in the observed two-vCPU virt FDT.
    const uint64_t range[] = {offset, 0x200};
    const char compatible[] = "virtio,mmio";
    OSArray *drivers = OSArray::withCapacity(1);
    OSDictionary *personality = IOService::serviceMatching("IOPlatformDevice");
    OSDictionary *properties = OSDictionary::withCapacity(2);
    const OSSymbol *name = OSSymbol::withCString("NativeVirtioBlock");
    OSNumber *score = OSNumber::withNumber(1000U, 32);
    OSData *reg = OSData::withBytes(range, sizeof(range));
    OSData *type = OSData::withBytes(compatible, sizeof(compatible));
    bool ok = drivers && personality && properties && name && score && reg && type &&
        properties->setObject("reg", reg) && properties->setObject("compatible", type) &&
        personality->setObject("IOPropertyMatch", properties) &&
        personality->setObject("IOClass", name) && personality->setObject("IOProbeScore", score) &&
        drivers->setObject(personality) && gIOCatalogue->addDrivers(drivers, true);
    OSSafeReleaseNULL(type);
    OSSafeReleaseNULL(reg);
    OSSafeReleaseNULL(score);
    OSSafeReleaseNULL(name);
    OSSafeReleaseNULL(properties);
    OSSafeReleaseNULL(personality);
    OSSafeReleaseNULL(drivers);
    return ok;
}

extern "C" void madrid_qemu_storage_start(void)
{
    uint32_t aes = 0;
    if (PE_parse_boot_argn("madrid-qemu-aes", &aes, sizeof(aes)) && aes == 1 && isVirt()) {
        madrid_qemu_aes_start();
    }
    uint32_t enabled = 0;
    if (!PE_parse_boot_argn("madrid-qemu-block", &enabled, sizeof(enabled)) || enabled != 1) return;
    madrid_qemu_storage_phase = 1;
    if (!isVirt()) return;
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
#ifdef MADRID_VERIFIED_ROOT
    if (!native_source_root_policies_load() || verified_root_policy_count != 2) return;
    if (publishTransport(0x02003c00) && publishTransport(0x02003e00)) madrid_qemu_storage_phase = 6;
#else
    if (publishTransport()) madrid_qemu_storage_phase = 6;
#endif
}
