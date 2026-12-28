// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU-only, read-only transport. Translate the two SCSI commands emitted
// by MadridStorage.c to 512-byte sectors on a pair of virtual disks.
#pragma once
#include "MadridStorage.h"

struct MadridVirtualLuns {
    uint64_t generation;
    uint64_t sectors[2];
    bool (*read)(void *owner, unsigned index, uint64_t sector, void *out, uint32_t bytes);
    void *owner;
};

static inline bool madrid_virtual_receive(void *context, uint64_t epoch, unsigned lun, const uint8_t cdb[16],
                                          void *out, uint32_t bytes, struct MadridScsiResult *result)
{
    struct MadridVirtualLuns *port = (struct MadridVirtualLuns *)context;
    if (!port || !epoch || epoch != port->generation || !port->read || !port->owner ||
        (lun != 0 && lun != 4) || !cdb || !out || !result || cdb[14] || cdb[15]) return false;
    const unsigned index = lun == 4;
    const uint64_t sectors = port->sectors[index];
    const unsigned ratio = MADRID_UFS_LBA / 512;
    const uint64_t blocks = sectors / ratio;
    if (sectors % ratio || blocks < 12 || sectors > UINT64_MAX / 512) return false;
    uint64_t lba = 0;
    for (unsigned i = 2; i < 10; i++) lba = (lba << 8) | cdb[i];
    if (cdb[10] || cdb[11] || cdb[12]) return false;
    if (cdb[0] == 0x9e) {
        if (cdb[1] != 0x10 || lba || cdb[13] != 32 || bytes != 32) return false;
        uint8_t *p = (uint8_t *)out;
        for (unsigned i = 0; i < 32; i++) p[i] = 0;
        for (unsigned i = 0; i < 8; i++) p[7-i] = (uint8_t)((blocks-1) >> (8*i));
        p[10] = MADRID_UFS_LBA >> 8;
    } else if (cdb[0] == 0x88) {
        const unsigned count = cdb[13];
        if (cdb[1] || !count || count > MADRID_STORAGE_PAGE / MADRID_UFS_LBA ||
            lba >= blocks || count > blocks-lba || bytes != count*MADRID_UFS_LBA ||
            !port->read(port->owner, index, lba*ratio, out, bytes)) return false;
    } else {
        return false;
    }
    if (port->generation != epoch) return false;
    result->generation = epoch;
    result->transferred = bytes;
    result->lun = lun;
    result->host_status = result->target_status = result->sense_bytes = 0;
    return true;
}
