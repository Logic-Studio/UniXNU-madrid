// Offline adapter for the unmodified, pinned DarwinBoot parser and layout routines.
// Input pointers always refer to host memory. No firmware services or image entry.
#include <stddef.h>
#include <stdint.h>

typedef uint8_t UINT8;
typedef uint32_t UINT32;
typedef uint64_t UINT64;
typedef size_t UINTN;
typedef char CHAR8;
typedef int BOOLEAN;
typedef int EFI_STATUS;
#define STATIC static
#define CONST const
#define VOID void
#define TRUE 1
#define FALSE 0
#define EFI_SUCCESS 0
#define EFI_UNSUPPORTED 3
#define EFI_LOAD_ERROR 1
#define EFI_ERROR(s) ((s) != EFI_SUCCESS)
#define MAX_UINT64 UINT64_MAX
#define MAX_UINTN SIZE_MAX
#define SIZE_256MB (256ULL << 20)
#define SIZE_32MB (32ULL << 20)
#define SIZE_2MB (2ULL << 20)
#define SIZE_16KB 16384ULL
#define EFI_PAGE_MASK 4095
#define MIN(a,b) ((a)<(b)?(a):(b))
#define MAX(a,b) ((a)>(b)?(a):(b))
#define ALIGN_VALUE(a,b) (((a)+(UINT64)(b)-1) & ~((UINT64)(b)-1))

static UINT32 U32(const UINT8 *p) {
    return (UINT32)p[0] | (UINT32)p[1] << 8 | (UINT32)p[2] << 16 | (UINT32)p[3] << 24;
}
static UINT64 U64(const UINT8 *p) { return U32(p) | (UINT64)U32(p+4) << 32; }
static void ZeroMem(void *p, UINTN n) {
    UINT8 *v = p;
    while (n--) *v++ = 0;
}
static int CompareMem(const void *p, const void *q, UINTN n) {
    const UINT8 *a = p, *b = q;
    while (n--) {
        if (*a != *b) return (int)*a - (int)*b;
        ++a;
        ++b;
    }
    return 0;
}
static const UINT8 *ScanMem8(const UINT8 *p, UINTN n, UINT8 value) {
    for (UINTN i = 0; i < n; i++) if (p[i] == value) return p+i;
    return NULL;
}
static int AsciiStrCmp(const CHAR8 *p, const CHAR8 *q) {
    while (*p && *p == *q) { p++; q++; }
    return (UINT8)*p - (UINT8)*q;
}
static int IsZeroBuffer(const UINT8 *p, UINTN n) {
    while (n--) if (*p++) return 0;
    return 1;
}

// The memory map uses the fixed AArch64 EFI v1 prefix, with a caller-supplied
// stride. DescribeWindow only updates MemorySizeActual in the local result.
typedef struct {
    UINT32 Type, Padding;
    UINT64 PhysicalStart, VirtualStart, NumberOfPages, Attribute;
} EFI_MEMORY_DESCRIPTOR;
_Static_assert(sizeof(EFI_MEMORY_DESCRIPTOR) == 40, "EFI v1 descriptor");
typedef struct { UINT64 MemorySizeActual; } DARWIN_BOOT_ARGS;
enum { EfiLoaderCode=1, EfiLoaderData, EfiBootServicesCode, EfiBootServicesData,
       EfiConventionalMemory=7, EFI_PAGE_SIZE=4096, MAX_RANGES=64 };
static UINT64 ReadUnaligned64(const UINT64 *p) { return U64((const UINT8 *)p); }
static void WriteUnaligned64(UINT64 *p, UINT64 value) {
    for (UINTN i = 0; i < 8; i++) ((UINT8 *)p)[i] = (UINT8)(value >> (8*i));
}

#include "MadridLoader.inc"

// Hypothetical first choice only. No AllocatePages, no service callbacks and
// no dereferencing addresses found in the map or in the exclusion table.
int madrid_span(const UINT8 *map, UINTN bytes, UINTN stride, UINT64 *fields, UINT8 *table) {
    (void)DarwinOutsideRanges;
    if (!map || (uintptr_t)map % 8 || !fields || !table || stride < 40 || stride > 4096 ||
        stride % 8 || !bytes || bytes % stride || bytes / stride > 2048) return 1;
    UINT64 link = fields[0], used = fields[1], size = fields[2], floor = fields[3];
    if (link % SIZE_16KB || !DarwinWindowSizeValid(size) || link > MAX_UINT64-size ||
        !used || used % SIZE_16KB || used > size-BLOCK_SIZE || floor % SIZE_2MB) return 2;
    if (fields[4]) {
        UINT64 high = DarwinDynamicHighWindowSize(map, bytes, stride, BLOCK_SIZE,
                                                 SIZE_256MB, 0x400000000ULL, size, NULL, NULL, NULL);
        if (DarwinWindowSizeValid(high) && link <= MAX_UINT64-high) size = high;
    }
    UINT64 head = ALIGN_VALUE(used + DARWIN_WINDOW_RESERVE(size), SIZE_16KB);
    UINT64 usable = 0;
    UINT64 base = DarwinWindowStart(map, bytes, stride, BLOCK_SIZE, link & (BLOCK_SIZE-1),
                                    head, size, floor, MAX_UINT64, 0, &usable);
    fields[0] = size;
    fields[1] = head;
    fields[2] = base;
    fields[3] = usable;
    fields[4] = fields[5] = 0;
    if (!base) return 0;
    DARWIN_BOOT_ARGS args;
    UINTN count = 0;
    if (!DescribeWindow(map, bytes, stride, base, size, head, table, MAX_RANGES, &args, &count)) return 3;
    fields[4] = args.MemorySizeActual;
    fields[5] = count;
    return 0;
}

int madrid_parse_kernel(const UINT8 *image, UINTN size, UINT64 *fields) {
    KERNEL k;
    if (!image || !fields || size > KERNEL_LIMIT || EFI_ERROR(ParseKernel(image, size, &k))) return 1;
    fields[0] = k.Base;
    fields[1] = k.End;
    fields[2] = k.Entry;
    fields[3] = k.Count;
    return 0;
}

// Walk one ADT exactly as DarwinBoot does before it copies the tree for XNU.
int madrid_parse_tree(const UINT8 *tree, UINTN size) {
    UINTN offset = 0, found[4] = {MAX_UINTN, MAX_UINTN, MAX_UINTN, MAX_UINTN};
    UINTN excluded = MAX_UINTN, capacity = 0, inputs = MAX_UINTN;
    UINT64 window = 0, floor = 0;
    BOOLEAN packed = FALSE;
    return tree && AdtNode(tree, size, &offset, 0, 3, found, found+1, found+2, found+3, &window, &floor,
                           &packed, &excluded, &capacity, &inputs) && offset == size;
}

// Exact Madrid transport fixture: no data seed, addon, policy file or memory floor.
int madrid_parse_volume(const UINT8 *image, UINTN size, const UINT8 *tree, UINTN treeSize,
                        const UINT8 *bundle, UINTN bundleSize, UINT64 *fields) {
    KERNEL k;
    LAYOUT layout;
    if (!image || !tree || !bundle || !fields || size > KERNEL_LIMIT ||
        EFI_ERROR(ParseKernel(image, size, &k))) return 1;
    UINTN offset = 0, disk = MAX_UINTN, trust = MAX_UINTN, addon = MAX_UINTN, policy = MAX_UINTN;
    UINTN excluded = MAX_UINTN, capacity = 0, inputs = MAX_UINTN;
    UINT64 window = 0, floor = 0;
    BOOLEAN packed = FALSE;
    if (!AdtNode(tree, treeSize, &offset, 0, 3, &disk, &trust, &addon, &policy, &window, &floor,
                 &packed, &excluded, &capacity, &inputs) || offset != treeSize ||
        !AdtWindowConsistent(floor, excluded)) return 2;
    if (disk != MAX_UINTN || addon != MAX_UINTN || policy != MAX_UINTN || packed || floor ||
        excluded != MAX_UINTN || capacity) return 3;
    if (trust == MAX_UINTN || !IsZeroBuffer(tree+trust, 16) || !ValidTrustCaches(bundle, bundleSize)) return 4;
    if (!window) window = WINDOW_SIZE;
    if (k.Base > MAX_UINT64-window) return 5;
    // Match DarwinBoot's own alignment probe. Return relative offsets only.
    UINT64 address = BLOCK_SIZE + (k.Base & (BLOCK_SIZE-1));
    PlaceImage(address, &k, treeSize, 0, bundleSize, 0, 0, &layout);
    if (layout.Used > window - BLOCK_SIZE) return 6;
    fields[0] = window;
    fields[1] = layout.Args-address;
    fields[2] = layout.Tree-address;
    fields[3] = layout.TrustCache-address;
    fields[4] = layout.Used;
    fields[5] = trust;
    return 0;
}
