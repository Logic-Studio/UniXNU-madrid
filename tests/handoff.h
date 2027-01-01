// SPDX-License-Identifier: BSD-2-Clause-Patent
// Copyright (c) 2027, JohnsonGee

#pragma once
#include "MadridStorage.h"

#ifdef __cplusplus
extern "C" {
#endif

// The only /chosen property and header the kernel path can observe in a test.
struct MadridTestTree {
    const void *table;
    unsigned bytes;
    const uint8_t *header;
    bool chosen, present;
};
extern struct MadridTestTree madrid_test_tree;
bool kernel_root_open(struct MadridScsiVolume *volume, uint64_t generation, void *page, size_t bytes);

#ifdef __cplusplus
}
#endif
