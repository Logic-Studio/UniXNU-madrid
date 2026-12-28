#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { MADRID_UFS_LBA = 4096, MADRID_STORAGE_PAGE = 16384 };

// Private immutable metadata from the same controller generation. Read
// last_block and block_bytes from the media, not from the GPT itself.
// Captures omit the protective MBR. Only the GPT header and its array
// (primary) or the array and final header (backup) are supplied.
struct MadridGpt {
    const uint8_t *primary, *backup;
    size_t primary_bytes, backup_bytes;
    uint64_t generation, last_block;
    uint32_t lun, block_bytes;
};

struct MadridStorage {
    uint64_t generation, first_lba, last_lba;
    uint32_t sector_bytes, partition_index;
};

struct MadridPageRead {
    uint64_t lba;
    uint32_t blocks, valid_bytes;
};

// Only for a confirmed Madrid 16 GB / 1 TB. Provide disjoint scratch space
// for one uint16_t per GPT entry in the larger array. No heap or I/O.
bool madrid_verify_storage(unsigned ram_gb, unsigned storage_tb,
                           const struct MadridGpt *data, const struct MadridGpt *boot,
                           uint16_t *scratch, size_t entries, struct MadridStorage *out);

// Relative page 0 starts exactly at userdata. Do not align the disk LBA
// outwards. Invalidate the snapshot immediately on link or media change.
bool madrid_userdata_page(const struct MadridStorage *layout, uint64_t generation, uint64_t page,
                          struct MadridPageRead *out);

// The provider must check generation synchronously before and after the
// read and own the buffer until completion. No write interface exists.
typedef bool (*MadridReadBlocks)(void *context, uint64_t generation, unsigned lun, uint64_t lba,
                                  uint32_t blocks, void *destination, size_t bytes);
bool madrid_userdata_read(const struct MadridStorage *layout, uint64_t generation, uint64_t page,
                          MadridReadBlocks read_blocks, void *context, void *destination, size_t bytes);

// Synchronous SCSI data-in provider. Only READ CAPACITY(16) and READ(16)
// are generated. The provider owns DMA, mappings and any bounce buffer.
// Verify controller generation before and after I/O, fill every completion
// field and retire all DMA before returning, including on failure.
struct MadridScsiResult {
    uint64_t generation;
    uint32_t transferred, lun;
    uint8_t host_status, target_status, sense_bytes;
};

typedef bool (*MadridScsiReceive)(void *context, uint64_t generation, unsigned lun,
                                   const uint8_t cdb[16], void *buffer, uint32_t bytes,
                                   struct MadridScsiResult *result);

struct MadridScsiPort {
    uint64_t generation;
    MadridScsiReceive receive;
    void *context;
};

struct MadridScsiVolume {
    struct MadridScsiPort port;
    struct MadridStorage layout;
    bool busy, failed;
};

// Zero-initialize and serialize all access. The workspace holds four equal
// GPT windows, each a multiple of 4 KiB and at least 20 KiB. Scratch is
// separate and holds one index per entry. Only the layout is retained.
bool madrid_scsi_open(struct MadridScsiVolume *volume, unsigned ram_gb, unsigned storage_tb,
                       const struct MadridScsiPort *port, void *workspace, size_t bytes,
                       uint16_t *scratch, size_t entries);
bool madrid_scsi_read(struct MadridScsiVolume *volume, uint64_t generation, uint64_t page,
                       void *destination, size_t bytes);
bool madrid_scsi_close(struct MadridScsiVolume *volume, uint64_t generation);

#ifdef __cplusplus
}
#endif
