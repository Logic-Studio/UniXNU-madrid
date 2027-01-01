// SPDX-License-Identifier: BSD-2-Clause-Patent
// Copyright (c) 2027, JohnsonGee

// Build the kernel-only root path next to the portable one, with a synthetic
// loader tree and digest provider in place of XNU.
#define MADRID_KERNEL 1
#define madrid_verify_storage kernel_verify_storage
#define madrid_userdata_page kernel_userdata_page
#define madrid_userdata_read kernel_userdata_read
#define madrid_scsi_open kernel_scsi_open
#define madrid_scsi_read kernel_scsi_read
#define madrid_scsi_close kernel_scsi_close
#define madrid_file_open kernel_file_open
#define madrid_data_owned kernel_data_owned
#define madrid_root_open kernel_root_open
#define madrid_root_blocks kernel_root_blocks
#define madrid_root_read kernel_root_read
#include "../drivers/MadridStorage.c"
#include "handoff.h"

struct MadridTestTree madrid_test_tree;

static bool same(const char *a, const char *b)
{
    while (*a && *a == *b) ++a, ++b;
    return *a == *b;
}

int SecureDTLookupEntry(const struct OpaqueDTEntry *from, const char *path, const struct OpaqueDTEntry **entry)
{
    if (from || !same(path, "/chosen") || !madrid_test_tree.chosen) return 0;
    *entry = (const struct OpaqueDTEntry *)&madrid_test_tree;
    return 1;
}

int SecureDTGetProperty(const struct OpaqueDTEntry *entry, const char *name, const void **value, unsigned int *bytes)
{
    if (entry != (const struct OpaqueDTEntry *)&madrid_test_tree || !same(name, "madrid-root-extents") ||
        !madrid_test_tree.present) return 0;
    *value = madrid_test_tree.table;
    *bytes = madrid_test_tree.bytes;
    return 1;
}

const struct ccdigest_info *ccsha256_di(void)
{
    return (const struct ccdigest_info *)&madrid_test_tree;
}

// Python computed the SHA-256 of this one header. Any other input gets zeros.
void ccdigest(const struct ccdigest_info *algorithm, size_t bytes, const void *data, void *digest)
{
    const uint8_t *header = madrid_test_tree.header;
    bool known = algorithm == ccsha256_di() && bytes == 4064 && header && !compare(data, header, bytes);
    for (unsigned i = 0; i < 32; ++i) ((uint8_t *)digest)[i] = known ? header[4064+i] : 0;
}
