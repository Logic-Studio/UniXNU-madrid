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

#include "MadridLoader.inc"

int madrid_parse_kernel(const UINT8 *image, UINTN size, UINT64 *fields) {
    KERNEL k;
    if (!image || !fields || size > KERNEL_LIMIT || EFI_ERROR(ParseKernel(image, size, &k))) return 1;
    fields[0] = k.Base;
    fields[1] = k.End;
    fields[2] = k.Entry;
    fields[3] = k.Count;
    return 0;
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
