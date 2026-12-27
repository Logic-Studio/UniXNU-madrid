// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU virt only. Register before IOKitInitializeTime, as in sheng's BoardClock.
// ArmDTPlatform keeps its own lower bound. There is no set callback.
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IORegistryEntry.h>
#include <libkern/c++/OSData.h>
#include <string.h>
#include "MadridPL031.h"

extern "C" {
void armdt_platform_clock_register(int (*read)(uint64_t *), void (*set)(uint64_t));
volatile uint32_t madrid_rtc_registered = 0;
volatile uint32_t madrid_rtc_reads = 0;
volatile uint32_t madrid_rtc_error = 0;
volatile uint64_t madrid_rtc_first = 0;
}

namespace {
IOMemoryMap *window;
const volatile uint32_t *registers;
uint8_t busy;

bool resource()
{
    IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
    if (!root) return false;
    const char virt[] = "linux,dummy-virt";
    const uint64_t expected[] = {madrid_rtc::address, madrid_rtc::length};
    OSData *compatible = OSDynamicCast(OSData, root->getProperty("compatible"));
    OSData *property = OSDynamicCast(OSData, root->getProperty("madrid,qemu-pl031"));
    const bool ok = compatible && compatible->getLength() == sizeof(virt) &&
                    !memcmp(compatible->getBytesNoCopy(), virt, sizeof(virt)) &&
                    property && property->getLength() == sizeof(expected) &&
                    !memcmp(property->getBytesNoCopy(), expected, sizeof(expected));
    root->release();
    return ok;
}

int openWindow()
{
    if (!resource()) return 1;
    IODeviceMemory *memory = IODeviceMemory::withRange(madrid_rtc::address, madrid_rtc::length);
    if (!memory) return 2;
    window = memory->map(kIOMapAnywhere | kIOMapInhibitCache | kIOMapReadOnly);
    memory->release();
    if (!window) return 3;
    registers = reinterpret_cast<const volatile uint32_t *>(window->getVirtualAddress());
    if (!registers || window->getLength() != madrid_rtc::length) {
        window->release();
        window = nullptr;
        registers = nullptr;
        return 4;
    }
    return 0;
}

int readClock(uint64_t *seconds)
{
    if (!seconds || __atomic_test_and_set(&busy, __ATOMIC_ACQUIRE)) return -1;
    // Never try another address if identification fails. Keep the mapping
    // for subsequent time-of-day reads only after a successful sample.
    int rc = static_cast<int>(madrid_rtc_error);
    if (!rc && !registers) rc = openWindow();
    if (!rc && !madrid_rtc::sample([](unsigned offset) {
            return registers[offset / sizeof(uint32_t)];
        }, seconds)) {
        window->release();
        window = nullptr;
        registers = nullptr;
        rc = 5;
    }
    if (!rc) {
        if (!madrid_rtc_reads) madrid_rtc_first = *seconds;
        madrid_rtc_reads = madrid_rtc_reads + 1;
    }
    madrid_rtc_error = static_cast<uint32_t>(rc);
    __atomic_clear(&busy, __ATOMIC_RELEASE);
    return rc;
}

struct Registration {
    Registration()
    {
        armdt_platform_clock_register(readClock, nullptr);
        madrid_rtc_registered = 1;
    }
} registration;
} // namespace
