// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU-only, after vfsinit. The original family must register before the
// UniXNU subclass. No physical driver personalities or device identities.
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" {
void madrid_aes_init(void) __asm__("__GLOBAL__sub_I_NativeAES.cpp");
void madrid_qemu_aes_start(void);
volatile uint32_t madrid_qemu_aes_phase = 0;
volatile uint32_t madrid_qemu_aes_error = 0;
extern volatile uint32_t native_aes_kat_status;
extern volatile uint32_t native_aes_registered;
}

extern "C" void madrid_qemu_aes_start(void)
{
    if (madrid_qemu_aes_phase) return;
    madrid_qemu_aes_phase = 1;
    OSReturn status = OSKextLoadKextWithIdentifier("com.apple.iokit.IOCryptoAcceleratorFamily");
    madrid_qemu_aes_error = static_cast<uint32_t>(status);
    if (status != kOSReturnSuccess) return;
    madrid_qemu_aes_phase = 2;
    const OSSymbol *name = OSSymbol::withCString("IOAESAccelerator");
    if (!name) return;
    const OSMetaClass *base = OSMetaClass::getMetaClassWithName(name);
    name->release();
    if (!base || base->getClassSize() != 0x120) return;
    madrid_qemu_aes_phase = 3;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return;
    madrid_aes_init();
    status = OSMetaClass::postModLoad(handle);
    madrid_qemu_aes_error = static_cast<uint32_t>(status);
    if (status != kOSReturnSuccess) return;
    madrid_qemu_aes_phase = 4;
    OSObject *object = OSMetaClass::allocClassWithName("NativeAES");
    IOService *aes = OSDynamicCast(IOService, object);
    IOService *parent = IOService::getResourceService();
    if (aes && parent && aes->init() && aes->attach(parent)) {
        madrid_qemu_aes_phase = 5;
        if (!aes->start(parent)) {
            aes->detach(parent);
        } else if (native_aes_kat_status == 1 && native_aes_registered == 1) {
            madrid_qemu_aes_phase = 6;
        }
    }
    OSSafeReleaseNULL(object);
}
