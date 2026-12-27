// Host-only PI services for the staged Madrid PEI producer. All pointers
// refer to test objects. The recorded physical addresses are never mapped.
// SPDX-License-Identifier: BSD-2-Clause
#include <stddef.h>
#include <stdint.h>

typedef uint64_t UINT64, UINTN, EFI_STATUS;
typedef uint32_t UINT32;
typedef int32_t INT32;
typedef uint8_t BOOLEAN;
typedef char CHAR8;
typedef struct { UINT32 A; uint16_t B, C; uint8_t D[8]; } EFI_GUID;
typedef struct {
    uint16_t Type, Length;
    UINT32 Reserved;
    struct {
        EFI_GUID Name;
        UINT64 MemoryBaseAddress, MemoryLength;
        UINT32 MemoryType, Reserved;
    } AllocDescriptor;
} EFI_HOB_MEMORY_ALLOCATION;
_Static_assert(sizeof(EFI_HOB_MEMORY_ALLOCATION) == 48, "PI memory allocation size");
#define STATIC static
#define CONST const
#define VOID void
#define TRUE 1
#define FALSE 0
#define MAX_UINT64 UINT64_MAX
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define EFI_PAGE_SIZE 4096
#define SIZE_16MB (16u << 20)
#define SIZE_256MB (256u << 20)
#define EFI_SUCCESS 0
#define EFI_INVALID_PARAMETER 2
#define EFI_OUT_OF_RESOURCES 9
#define EFI_NOT_FOUND 14
#define EFI_ALREADY_STARTED 20
#define EFI_COMPROMISED_DATA 33
#define EFI_HOB_TYPE_MEMORY_ALLOCATION 2
#define EfiReservedMemoryType 0
#define CopyMem __builtin_memcpy
#define SwapBytes32 __builtin_bswap32
#define SwapBytes64 __builtin_bswap64
#define GET_HOB_LENGTH(h) ((h)->Length)
#define GET_NEXT_HOB(h) ((h)+1)

static EFI_HOB_MEMORY_ALLOCATION allocations[2];
static unsigned count, published, exhaust;
static UINT64 record[2];
static const EFI_GUID *guid;

static EFI_HOB_MEMORY_ALLOCATION *GetNextHob(unsigned type, EFI_HOB_MEMORY_ALLOCATION *p) {
    return (type == 2 && p < allocations + count) ? p : NULL;
}
#define GetFirstHob(t) GetNextHob(t,allocations)

static void *GetFirstGuidHob(const EFI_GUID *id) {
    return (published && id == guid) ? record : NULL;
}

static void *BuildGuidDataHob(const EFI_GUID *id, const void *data, UINTN n) {
    if (exhaust || n != sizeof(record)) return NULL;
    CopyMem(record, data, sizeof(record));
    guid = id;
    ++published;
    return record;
}

#include "MadridPei.h"

#define CHECK(test) do { if (!(test)) return __LINE__; } while (0)
static _Alignas(8) uint8_t fdt[512];
static MADRID_PAYLOAD_HOB placement;

static void setup(UINT64 base, UINT64 size, int width) {
    const UINT64 end = base + size;
    placement = (MADRID_PAYLOAD_HOB){base, end};
    count = 1;
    published = exhaust = 0;
    allocations[0] = (EFI_HOB_MEMORY_ALLOCATION){
        .Type = 2, .Length = sizeof(allocations[0]),
        .AllocDescriptor = {.MemoryBaseAddress = base, .MemoryLength = (size + 4095) & ~4095ull}
    };
    allocations[1] = allocations[0];
    for (int i = 0; i < width; ++i) {
        fdt[61+width-1-i] = (uint8_t)(base >> (8*i));
        fdt[97+width-1-i] = (uint8_t)(end >> (8*i));
    }
}

static EFI_STATUS publish(int width) {
    return MadridPublishPayload(&placement, fdt, sizeof(fdt), fdt+61, width, fdt+97, width);
}

int madrid_pei_test(void) {
    const UINT64 sizes[] = {48, 4095, 4096, 4097, SIZE_256MB};
    const UINT64 base = 0x60000000;
    CHECK(ARRAY_SIZE(mMadridRequests) == 12 && ARRAY_SIZE(mMadridReserved) == 64);
    for (int width = 4; width <= 8; width += 4) {
        for (unsigned i = 0; i < ARRAY_SIZE(sizes); ++i) {
            setup(base, sizes[i], width);
            CHECK(publish(width) == EFI_SUCCESS && published == 1);
            CHECK(guid == &mMadridPayloadGuid && record[0] == base && record[1] == base + sizes[i]);
            CHECK(publish(width) == EFI_ALREADY_STARTED && published == 1);
        }
        setup(base, 4097, width);
        count = 0;
        CHECK(publish(width) == EFI_NOT_FOUND && !published);
        count = 2;
        CHECK(publish(width) == EFI_NOT_FOUND && !published);
        allocations[1].AllocDescriptor.MemoryBaseAddress += 4096;
        CHECK(publish(width) == EFI_NOT_FOUND && !published);
        allocations[1].AllocDescriptor.MemoryBaseAddress += 4096;
        exhaust = 1;
        CHECK(publish(width) == EFI_OUT_OF_RESOURCES && !published);
        exhaust = 0;
        CHECK(publish(width) == EFI_SUCCESS && published == 1);

        setup(base, 4097, width);
        --allocations[0].Length;
        CHECK(publish(width) == EFI_NOT_FOUND && !published);
        ++allocations[0].Length;
        allocations[0].AllocDescriptor.MemoryType = 7;
        CHECK(publish(width) == EFI_NOT_FOUND && !published);
        allocations[0].AllocDescriptor.MemoryType = 0;
        allocations[0].AllocDescriptor.MemoryLength = 4097;
        CHECK(publish(width) == EFI_NOT_FOUND && !published);
        allocations[0].AllocDescriptor.MemoryLength = UINT64_MAX;
        CHECK(publish(width) == EFI_NOT_FOUND && !published);
        setup(base, 4097, width);
        for (int i = 0; i < width; ++i) {
            fdt[61+i] ^= 1;
            CHECK(publish(width) == EFI_COMPROMISED_DATA && !published);
            fdt[61+i] ^= 1;
            fdt[97+i] ^= 1;
            CHECK(publish(width) == EFI_COMPROMISED_DATA && !published);
            fdt[97+i] ^= 1;
        }
        CHECK(MadridPublishPayload(&placement, fdt, 97+width-1, fdt+61, width, fdt+97, width)
              == EFI_COMPROMISED_DATA && !published);
        CHECK(MadridPublishPayload(&placement, fdt, sizeof(fdt), fdt+61, width, fdt+97, 12-width)
              == EFI_INVALID_PARAMETER && !published);
        CHECK(MadridPublishPayload(&placement, fdt+1, 128, fdt+61, width, fdt+97, width)
              == EFI_INVALID_PARAMETER && !published);
        CHECK(MadridPublishPayload(NULL, fdt, 128, fdt+61, width, fdt+97, width)
              == EFI_INVALID_PARAMETER && !published);
        CHECK(publish(3) == EFI_INVALID_PARAMETER && !published);
        CHECK(MadridPublishPayload(&placement, fdt, 97+width, fdt+61, width, fdt+97, width)
              == EFI_SUCCESS && published == 1);
    }
    setup(base + (1ull << 32), 4097, 4);
    CHECK(publish(4) == EFI_COMPROMISED_DATA && !published);
    setup(base + (1ull << 32), 4097, 8);
    CHECK(publish(8) == EFI_SUCCESS && record[0] == placement.Start && record[1] == placement.End);
    const UINT64 invalid[][2] = {{0, 48}, {base+1, 48}, {base, 47}, {base, SIZE_256MB+1},
                                  {0xa70ff000, 4096}, {0x7ffff000, 4097},
                                  {UINT64_MAX-4095, 48}, {UINT64_MAX-4095, 4096},
                                  {(UINTN)fdt & ~4095ull, 48}};
    for (unsigned i = 0; i < ARRAY_SIZE(invalid); ++i) {
        setup(invalid[i][0], invalid[i][1], 8);
        CHECK(publish(8) == EFI_COMPROMISED_DATA && !published);
    }
    return 0;
}
