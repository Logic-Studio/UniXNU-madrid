// Only for ArmVirtQemu edk2-stable202502. This revision exposes the complete
// FDT property, while the package DXE expects a pointer to its data bytes.
#include <Uefi.h>
#include <PiDxe.h>
#include <Library/FdtLib.h>
#include <Library/PrintLib.h>
#include <Library/SerialPortLib.h>
#include "MadridPayload.h"

STATIC CONST VOID *
FdtGetProp (CONST VOID *Fdt, INT32 Node, CONST CHAR8 *Name, INT32 *Length)
{
  CONST FDT_PROPERTY *Property = FdtGetProperty (Fdt, Node, Name, Length);
  return (Property == NULL) ? NULL : Property->Data;
}

// In a diskless boot the application cannot run if the DXE rejects the
// payload. Preserve the original decision and describe the rejected range
// on the ArmVirt UART. Never dump the payload or read an unverified DTB.
#define REPORT(...) do { \
  CHAR8 Line[192]; \
  UINTN Count = AsciiSPrint (Line, sizeof (Line), __VA_ARGS__); \
  SerialPortWrite ((UINT8 *)Line, Count); \
} while (0)

STATIC VOID
DescribeMap (UINT64 Base, UINT64 Bytes)
{
  UINTN Size = 0, Stride = 0, Key, At;
  UINT32 Version = 0;
  EFI_MEMORY_DESCRIPTOR *Map, D;
  EFI_STATUS Status;

  Status = gBS->GetMemoryMap (&Size, NULL, &Key, &Stride, &Version);
  if ((Status != EFI_BUFFER_TOO_SMALL) || !Size || (Size > SIZE_4MB)) {
    return;
  }
  Size += SIZE_64KB;
  Map = AllocatePool (Size);
  if (Map == NULL) {
    return;
  }
  Status = gBS->GetMemoryMap (&Size, Map, &Key, &Stride, &Version);
  REPORT ("MADRID-DXE map %r size=%lu stride=%lu version=%u\r\n", Status, Size, Stride, Version);
  if ((Status == EFI_SUCCESS) && (Stride >= sizeof (D)) && (Size % Stride == 0)) {
    for (At = 0; At < Size; At += Stride) {
      CopyMem (&D, (UINT8 *)Map + At, sizeof (D));
      if (!D.NumberOfPages || (D.PhysicalStart & (EFI_PAGE_SIZE - 1)) ||
          (D.NumberOfPages > (MAX_UINT64 - D.PhysicalStart) / EFI_PAGE_SIZE) ||
          ((D.PhysicalStart < Base + Bytes) && (D.PhysicalStart + D.NumberOfPages * EFI_PAGE_SIZE > Base))) {
        REPORT ("MADRID-DXE type=%u base=%lx pages=%lx attrs=%lx\r\n",
                D.Type, D.PhysicalStart, D.NumberOfPages, D.Attribute);
      }
    }
  }
  FreePool (Map);
}

STATIC BOOLEAN
TestLiveRange (UINT64 Base, UINT64 Bytes, BOOLEAN Payload)
{
  BOOLEAN Accept = MadridLiveRange (Base, Bytes, Payload);
  if (!Accept) {
    DescribeMap (Base, Bytes);
    REPORT ("MADRID-DXE FAIL range=%lx bytes=%lx payload=%u\r\n", Base, Bytes, (UINT32)Payload);
  }
  return Accept;
}

STATIC BOOLEAN
TestPayload (UINT64 Start, UINT64 End, UINT64 Tree, UINT64 Size)
{
  UINT64 Limit, Leases[ARRAY_SIZE (mMadridRequests)];
  UINTN Index;
  BOOLEAN Accept = MadridPayload (Start, End, Tree, Size);
  if (Accept) {
    REPORT ("MADRID-DXE live handoff accepted\r\n");
    return TRUE;
  }
  REPORT ("MADRID-DXE checking rejected handoff %lx..%lx dtb=%lx size=%lx\r\n", Start, End, Tree, Size);
  if (!MadridRange (Start, End, Tree, Size) || !MadridAllocation (Start, End)) {
    REPORT ("MADRID-DXE FAIL bounds or allocation HOB\r\n");
    return FALSE;
  }
  if (!TestLiveRange (Tree, Size, FALSE)) {
    return FALSE;
  }
  Limit = (End + EFI_PAGE_SIZE - 1) & ~((UINT64)EFI_PAGE_SIZE - 1);
  if (!MadridTreeRange ((VOID *)(UINTN)Tree, Start, Limit, Leases)) {
    REPORT ("MADRID-DXE FAIL device tree reservations\r\n");
    return FALSE;
  }
  if (!TestLiveRange (Start, Limit - Start, TRUE)) {
    return FALSE;
  }
  for (Index = 0; Index < ARRAY_SIZE (mMadridRequests); ++Index) {
    if (!TestLiveRange (Leases[Index], mMadridRequests[Index].Size, TRUE)) {
      return FALSE;
    }
  }
  REPORT ("MADRID-DXE FAIL snapshot or packed index\r\n");
  return FALSE;
}

#define MadridLiveRange TestLiveRange
#define MadridPayload TestPayload
#include "UniXNURamDiskDxe.c"
