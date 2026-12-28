// Serialized UFSHCI data-in queue for the Madrid SCSI reader.
// No controller discovery, clock, link, SMMU or register programming here.
#pragma once
#include "MadridStorage.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    MADRID_UTRD_BYTES = 32,
    MADRID_UFS_COMMAND = 4096,
    MADRID_UFS_RESPONSE = MADRID_UFS_COMMAND + 512,
    MADRID_UFS_PRDT = MADRID_UFS_COMMAND + 1024
};

// The platform provider owns two exclusive, contiguous 16 KiB DMA mappings.
// descriptors starts with the legacy transfer request list. Only slot 'tag'
// is used. Never share the command descriptor or bounce page with another
// outstanding command. A true result means the controller retired the
// request AND the provider synchronized both pages back to the CPU.
// If retirement is uncertain, return false and quarantine both pages.
// Do not reinitialize or release them until all DMA has stopped.
typedef bool (*MadridUfsSubmit)(void *context, uint64_t generation, unsigned tag, uint32_t bytes);

struct MadridUfsQueue {
    uint64_t generation;
    uint64_t descriptors_iova, data_iova;
    uint8_t *descriptors, *data;
    MadridUfsSubmit submit;
    void *context;
    unsigned tag;
    bool busy, failed;
};

// For MadridScsiPort.receive only. Serialize callers and invalidate generation
// on controller reset or media change. The destination is never given to DMA.
bool madrid_ufs_receive(void *context, uint64_t generation, unsigned lun, const uint8_t cdb[16],
                        void *buffer, uint32_t bytes, struct MadridScsiResult *result);

#ifdef __cplusplus
}
#endif
