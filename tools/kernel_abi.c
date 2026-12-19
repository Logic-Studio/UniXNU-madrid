// Compile against the actual patched XNU and DarwinBoot headers on arm64.
#include <stddef.h>
#include <stdint.h>
#include <pexpert/arm64/boot.h>
#include "BootArgs.h"

#define MATCH(x, y) \
    _Static_assert(offsetof(boot_args, x) == offsetof(DARWIN_BOOT_ARGS, y) && \
                   sizeof(((boot_args *)0)->x) == sizeof(((DARWIN_BOOT_ARGS *)0)->y), #x)

_Static_assert(sizeof(boot_args) == sizeof(DARWIN_BOOT_ARGS), "boot_args size");
MATCH(Revision, Revision);
MATCH(Version, Version);
MATCH(virtBase, VirtualBase);
MATCH(physBase, PhysicalBase);
MATCH(memSize, MemorySize);
MATCH(topOfKernelData, TopOfKernelData);
MATCH(Video, Video);
MATCH(machineType, MachineType);
MATCH(deviceTreeP, DeviceTree);
MATCH(deviceTreeLength, DeviceTreeLength);
MATCH(CommandLine, CommandLine);
MATCH(bootFlags, BootFlags);
MATCH(memSizeActual, MemorySizeActual);
