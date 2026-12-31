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

enum { MADRID_ROOT_OS = 0, MADRID_ROOT_SYSTEM_OS = 1, MADRID_ROOT_BLOCK = 512 };

struct MadridRootMap {
    uint64_t generation, image_bytes;
    uint64_t offset[2], length[2];
};

// Extent table of one pinned file inside Android's userdata, written by
// tools/extents.py. Rows hold {file block, userdata block, blocks} as 32-bit
// little-endian counts of 4 KiB, in file order. One 16 KiB page can index them all.
enum { MADRID_FILE_HEADER = 32, MADRID_FILE_ROW = 12, MADRID_FILE_EXTENTS = 8192 };
#define MADRID_FILE_PROPERTY "madrid-root-extents"

struct MadridFileMap {
    const uint8_t *rows;
    uint32_t count, blocks;
};

struct MadridScsiVolume {
    struct MadridScsiPort port;
    struct MadridStorage layout;
    struct MadridRootMap root;
    struct MadridFileMap file;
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

// Optional, between madrid_scsi_open and opening the root. Page 0 then starts at
// the file and nothing else in userdata can be requested until close. Keep the
// table private and unchanged until then. Scratch holds one index per extent.
// The table cannot tell whether Android has since moved or deleted the file.
bool madrid_file_open(struct MadridScsiVolume *volume, uint64_t generation, const void *table, size_t bytes,
                      uint16_t *scratch, size_t entries);

// Read-only check of a second pinned file, intended for the Data volume, while
// the root file is open. Page 0 of that file is a seal from tools/ownership.py:
// the table's CRC and a raw copy of the first block of both F2FS checkpoint packs.
// Android must seal after its last checkpoint. Any later checkpoint, table change
// or format makes this return false, as does an overlap with the root file. Call it
// again for every controller generation. True does not enable writes: no write
// interface exists. The workspace must be aligned for uint16_t.
enum { MADRID_DATA_WORK = 2 * MADRID_STORAGE_PAGE };
bool madrid_data_owned(struct MadridScsiVolume *volume, uint64_t generation, const void *table, size_t bytes,
                       void *work, size_t work_bytes);
bool madrid_scsi_close(struct MadridScsiVolume *volume, uint64_t generation);

// Read only the two 24A446 transport windows. A valid manifest identifies
// expected images. It does not authenticate any returned disk contents.
#ifdef MADRID_KERNEL
// The kernel takes pins from the profile and hashes the header using corecrypto.
// If the loader put an extent table in /chosen, it first maps that file. Without
// the property the root starts at userdata. An unusable table fails the open and
// never falls back to userdata, which then belongs to Android.
bool madrid_root_open(struct MadridScsiVolume *volume, uint64_t generation, void *page, size_t bytes);
#else
// Portable fixture reader. Pass a separately computed SHA-256 of bytes 0..4063
// and two independently known raw image digests. No test pins enter the kernel.
bool madrid_root_decode(const struct MadridStorage *layout, uint64_t generation,
                         const uint8_t *header, size_t bytes, const uint8_t digest[32],
                         const uint8_t pins[2][32], struct MadridRootMap *out);
#endif

// Serialized requests of 1..32 logical sectors, with a disjoint 16 KiB scratch
// page. Only copy the requested bytes. The caller retains responsibility for
// root policy and block verification before mounting or supplying content.
uint64_t madrid_root_blocks(const struct MadridScsiVolume *volume, uint64_t generation, unsigned window);
bool madrid_root_read(struct MadridScsiVolume *volume, uint64_t generation, unsigned window,
                       uint64_t block, void *destination, size_t bytes, void *page, size_t page_bytes);

#ifdef __cplusplus
}
#endif
