// SPDX-License-Identifier: BSD-2-Clause-Patent
// Only built into the separate ArmVirt whole-LUN test kernel.
#pragma once
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include "MadridVirtualLuns.h"
#include "MadridRootDevice.h"

using MadridQemuRead = bool (*)(IOService *, uint64_t, void *, uint32_t);

extern "C" {
extern volatile uint32_t madrid_qemu_lun_stage;
bool madrid_qemu_capture(IOService *transport, IOService *provider, uint64_t sectors, MadridQemuRead reader);
bool madrid_qemu_publish(unsigned nubs, unsigned disks);
}
