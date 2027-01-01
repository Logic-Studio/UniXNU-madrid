// SPDX-License-Identifier: BSD-2-Clause-Patent
// Copyright (c) 2027, JohnsonGee

// Clients of the writable QEMU overlay. Its writer addresses userdata linearly,
// so it must never be attached to a root that is mapped through a file.
#include "MadridStorage.h"
#define MADRID_QEMU_OVERLAY 1
#define rootfixture overlayfixture
#define madrid_roots_open overlay_roots_open
#define madrid_roots_close overlay_roots_close
#include "RootFixture.h"

static bool writable;
extern "C" bool madrid_qemu_root_writable(void) { return writable; }
extern "C" bool madrid_qemu_root_write(MadridScsiVolume *, uint64_t, unsigned, uint64_t, const void *, unsigned)
{
    return false;
}

// Bit 0 and 1 report whether read-only and writable media were published.
unsigned madrid_overlay_test(MadridScsiVolume *volume, uint64_t generation)
{
    using namespace overlayfixture;
    (void)complete;
    IOService provider;
    unsigned result = 0;
    for (unsigned i = 0; i < 2; ++i) {
        writable = i;
        published = 0;
        auto *owner = madrid_roots_open(&provider, volume, generation);
        if (!owner != !published || (owner && !madrid_roots_close(&owner, generation)) || !idle()) return 4;
        if (published) result |= 1u << i;
    }
    return result;
}
