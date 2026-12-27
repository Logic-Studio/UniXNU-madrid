#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { MADRID_ADRENO_850_V2 = 0x44051401 };
enum MadridGpuSelector { MADRID_GPU_SPEED_BIN = 1, MADRID_GPU_SKU = 2 };
enum MadridGpuMemory { MADRID_GPU_DDR = 1, MADRID_GPU_DDR9 = 2 };
enum MadridGen8Role { MADRID_GEN8_AQE = 1, MADRID_GEN8_SQE, MADRID_GEN8_GMU, MADRID_GEN8_ZAP };

// Wired identities only. The TBU's IOVA width is independent of the
// input width supported by the three levels of 4 KiB GPU page tables.
struct MadridGpuTopology {
    uint32_t chip;
    uint8_t tbu_bits, tbu_ports, levels;
    uint16_t user_sid, lpac_sid, gmu_sid;
};
const struct MadridGpuTopology *madrid_gen8_topology(uint32_t chip);

struct MadridGpuLevel {
    uint32_t frequency_hz, level;
    uint32_t bus_min, bus_target, bus_max; // Raw values from the selected vendor bus table.
    uint32_t acd_word;
    uint8_t initial, count;
    bool has_acd;
};

// Inventory only. The caller must supply an authoritative selector type,
// its value and the actual memory table. SKU 0 is valid, never a fallback.
// No fuse reads, voltage changes or votes are made.
bool madrid_gen8_level(uint32_t chip, unsigned selector, unsigned code, unsigned memory,
                       unsigned index, struct MadridGpuLevel *out);

struct MadridGmuSpan { uint32_t offset, bytes, address; };
struct MadridGmuIndex {
    uint32_t versions[5], data_bytes, uncovered_mask;
    struct MadridGmuSpan data[4];
};

// Index a stable, disjoint file buffer by its unaligned little-endian headers.
// Addresses are untrusted GMU metadata, never host pointers or proof of a
// valid allocation. This does not check the contents of the payloads.
bool madrid_gmu_index(uint32_t chip, const void *file, size_t bytes, struct MadridGmuIndex *out);
bool madrid_gen8_firmware_identity(uint32_t chip, unsigned role, size_t bytes, const uint8_t digest[32]);
#ifdef MADRID_KERNEL
// Use only after corecrypto initialization. Identity is not device authorization.
bool madrid_gen8_check(uint32_t chip, unsigned role, const void *file, size_t bytes);
#endif

#ifdef __cplusplus
}
#endif
