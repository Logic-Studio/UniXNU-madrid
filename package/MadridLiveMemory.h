/** Check the live DXE map before dereferencing a firmware-owned payload.
    No page can be borrowed from normal RAM or a runtime allocation.
    SPDX-License-Identifier: BSD-2-Clause
**/
#ifndef MADRID_LIVE_MEMORY_H_
#define MADRID_LIVE_MEMORY_H_

#include <Library/FdtLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>

#include "MadridReserved.h"

STATIC BOOLEAN
MadridOutsideReserved (UINT64 Base, UINT64 Bytes)
{
  UINTN Index;

  if ((Base == 0) || (Bytes == 0) || (Base > MAX_UINT64 - Bytes)) {
    return FALSE;
  }
  for (Index = 0; Index < ARRAY_SIZE (mMadridReserved); ++Index) {
    if ((Base < mMadridReserved[Index][1]) && (Base + Bytes > mMadridReserved[Index][0])) {
      return FALSE;
    }
  }
  return TRUE;
}

// A single descriptor must contain the complete interval. Disallow ambiguity
// even on an unsorted map, and use DescriptorSize rather than sizeof for steps.
STATIC BOOLEAN
MadridMapCovers (CONST VOID *Map, UINTN Size, UINTN Stride, UINT32 Version,
                 UINT64 Base, UINT64 Bytes, BOOLEAN Payload)
{
  UINTN Index;
  BOOLEAN Found = FALSE;

  if ((Map == NULL) || (Version != EFI_MEMORY_DESCRIPTOR_VERSION) ||
      (Stride < sizeof (EFI_MEMORY_DESCRIPTOR)) || (Stride > 4096) || (Stride & 7) ||
      !Size || (Size > SIZE_4MB) || (Size % Stride) || !Base || !Bytes ||
      (Base > MAX_UINT64 - Bytes)) {
    return FALSE;
  }
  for (Index = 0; Index < Size; Index += Stride) {
    EFI_MEMORY_DESCRIPTOR D;
    UINT64 End;

    CopyMem (&D, (CONST UINT8 *)Map + Index, sizeof (D));
    if (!D.NumberOfPages || (D.PhysicalStart & (EFI_PAGE_SIZE - 1)) ||
        (D.NumberOfPages > (MAX_UINT64 - D.PhysicalStart) / EFI_PAGE_SIZE)) {
      return FALSE;
    }
    End = D.PhysicalStart + D.NumberOfPages * EFI_PAGE_SIZE;
    if ((D.PhysicalStart >= Base + Bytes) || (End <= Base)) {
      continue;
    }
    if (Found || (D.PhysicalStart > Base) || (End < Base + Bytes) ||
        (D.Attribute & (EFI_MEMORY_RUNTIME | EFI_MEMORY_RP))) {
      return FALSE;
    }
    if ((D.Type != EfiReservedMemoryType) &&
        (Payload || ((D.Type != EfiBootServicesData) && (D.Type != EfiLoaderData)))) {
      return FALSE;
    }
    Found = TRUE;
  }
  return Found;
}

STATIC BOOLEAN
MadridLiveMap (UINT64 Base, UINT64 Bytes, BOOLEAN Payload, CONST UINT64 *Leases)
{
  UINTN Size = 0, Key, Stride = 0, Attempt, Index;
  UINT32 Version = 0;
  EFI_STATUS Status;
  EFI_MEMORY_DESCRIPTOR *Map;
  BOOLEAN Valid;

  Status = gBS->GetMemoryMap (&Size, NULL, &Key, &Stride, &Version);
  for (Attempt = 0; (Attempt < 3) && (Status == EFI_BUFFER_TOO_SMALL); ++Attempt) {
    if (!Size || (Size > SIZE_4MB - SIZE_64KB)) {
      return FALSE;
    }
    Size += SIZE_64KB;
    Map = AllocatePool (Size);
    if (Map == NULL) {
      return FALSE;
    }
    Status = gBS->GetMemoryMap (&Size, Map, &Key, &Stride, &Version);
    Valid = (Status == EFI_SUCCESS) &&
            MadridMapCovers (Map, Size, Stride, Version, Base, Bytes, Payload);
    if (Valid && (Leases != NULL)) {
      for (Index = 0; Index < ARRAY_SIZE (mMadridRequests); ++Index) {
        if (!MadridMapCovers (Map, Size, Stride, Version, Leases[Index], mMadridRequests[Index].Size, TRUE)) {
          Valid = FALSE;
          break;
        }
      }
    }
    FreePool (Map);
    if (Valid) {
      return TRUE;
    }
  }
  return FALSE;
}

STATIC BOOLEAN
MadridLiveRange (UINT64 Base, UINT64 Bytes, BOOLEAN Payload)
{
  return MadridLiveMap (Base, Bytes, Payload, NULL);
}

STATIC BOOLEAN
MadridActiveNode (CONST VOID *Fdt, INT32 Node)
{
  CONST FDT_PROPERTY *Status;
  INT32 Length;

  Status = FdtGetProperty (Fdt, Node, "status", &Length);
  // Unknown or malformed status is never evidence that a reservation is free.
  return (Status == NULL) || (Length != sizeof ("disabled")) ||
         (CompareMem (Status->Data, "disabled", sizeof ("disabled")) != 0);
}

STATIC BOOLEAN
MadridEnabled (CONST VOID *Fdt, INT32 Node)
{
  CONST FDT_PROPERTY *Status;
  INT32 Length;

  Status = FdtGetProperty (Fdt, Node, "status", &Length);
  return ((Status == NULL) && (Length == -FDT_ERR_NOTFOUND)) ||
         ((Status != NULL) && (((Length == sizeof ("okay")) &&
                                (CompareMem (Status->Data, "okay", sizeof ("okay")) == 0)) ||
                               ((Length == sizeof ("ok")) &&
                                (CompareMem (Status->Data, "ok", sizeof ("ok")) == 0))));
}

STATIC BOOLEAN
MadridPropertyIs (CONST VOID *Fdt, INT32 Node, CONST CHAR8 *Key, CONST VOID *Value, INT32 Bytes)
{
  CONST FDT_PROPERTY *Prop;
  INT32 Length;

  Prop = FdtGetProperty (Fdt, Node, Key, &Length);
  return (Prop != NULL) && (Length == Bytes) && (CompareMem (Prop->Data, Value, Bytes) == 0);
}

STATIC BOOLEAN
MadridWideCells (CONST VOID *Fdt, INT32 Node)
{
  // libfdt defaults a missing #address-cells to two. Require both declarations.
  STATIC CONST UINT8 Two[4] = { 0, 0, 0, 2 };

  return MadridPropertyIs (Fdt, Node, "#address-cells", Two, sizeof (Two)) &&
         MadridPropertyIs (Fdt, Node, "#size-cells", Two, sizeof (Two));
}

STATIC BOOLEAN
MadridMemoryNode (CONST VOID *Fdt, INT32 Node)
{
  return MadridPropertyIs (Fdt, Node, "device_type", "memory", sizeof ("memory")) &&
         MadridEnabled (Fdt, Node);
}

// The vendor CDSP FAR points to an IOVA, with no CPU allocation. Accept
// only the two reciprocal, unique phandles from the exact Madrid binding.
STATIC BOOLEAN
MadridSingleHandle (CONST VOID *Fdt, INT32 Node, CONST VOID *Cell)
{
  UINT32 Handle = Fdt32ToCpu (ReadUnaligned32 ((CONST UINT32 *)Cell));

  return Handle && (Handle != 0xffffffffU) &&
         (FdtNodeOffsetByPropertyValue (Fdt, -1, "phandle", Cell, 4) == Node) &&
         (FdtNodeOffsetByPropertyValue (Fdt, Node, "phandle", Cell, 4) == -FDT_ERR_NOTFOUND) &&
         (FdtNodeOffsetByPropertyValue (Fdt, -1, "linux,phandle", Cell, 4) == -FDT_ERR_NOTFOUND);
}

STATIC BOOLEAN
MadridFar (CONST VOID *Fdt, INT32 Node)
{
  STATIC CONST UINT8 Aperture[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 255, 255, 255, 255 };
  STATIC CONST UINT8 Format[4] = { 0, 0, 0, 1 };
  STATIC CONST UINT8 Bank[4] = { 0, 0, 0, 12 };
  STATIC CONST UINT8 Pd[4] = { 0, 0, 0, 10 };
  CONST FDT_PROPERTY *Addresses, *Region;
  INT32 Length, At, Cb, Parent;

  // Exactly two properties, no possible reg, size, flags or child nodes.
  At = FdtFirstPropertyOffset (Fdt, Node);
  if (At < 0) {
    return FALSE;
  }
  At = FdtNextPropertyOffset (Fdt, At);
  if ((At < 0) || (FdtNextPropertyOffset (Fdt, At) != -FDT_ERR_NOTFOUND) ||
      (FdtFirstSubnode (Fdt, Node) != -FDT_ERR_NOTFOUND)) {
    return FALSE;
  }
  Cb = FdtPathOffset (Fdt, "/soc/remoteproc-cdsp@26300000/glink-edge/qcom,fastrpc/compute-cb@10");
  if (Cb < 0) {
    return FALSE;
  }
  Parent = FdtParentOffset (Fdt, Cb);
  Addresses = FdtGetProperty (Fdt, Node, "iommu-addresses", &Length);
  if ((Parent < 0) || (Addresses == NULL) || (Length != 20) ||
      (CompareMem (Addresses->Data + 4, Aperture, sizeof (Aperture)) != 0) ||
      !MadridSingleHandle (Fdt, Cb, Addresses->Data)) {
    return FALSE;
  }
  Region = FdtGetProperty (Fdt, Cb, "memory-region", &Length);
  return (Region != NULL) && (Length == 4) && MadridSingleHandle (Fdt, Node, Region->Data) &&
         MadridWideCells (Fdt, Parent) &&
         MadridPropertyIs (Fdt, Parent, "compatible", "qcom,fastrpc", sizeof ("qcom,fastrpc")) &&
         MadridPropertyIs (Fdt, Parent, "qcom,dsp-iova-format", Format, sizeof (Format)) &&
         MadridPropertyIs (Fdt, Cb, "compatible", "qcom,fastrpc-compute-cb", sizeof ("qcom,fastrpc-compute-cb")) &&
         MadridPropertyIs (Fdt, Cb, "reg", Bank, sizeof (Bank)) &&
         MadridPropertyIs (Fdt, Cb, "pd-type", Pd, sizeof (Pd)) &&
         MadridPropertyIs (Fdt, Cb, "alloc-size-range", Aperture, sizeof (Aperture));
}

STATIC BOOLEAN
MadridDram (CONST VOID *Fdt, UINT64 Base, UINT64 Limit)
{
  CONST FDT_PROPERTY *Prop;
  INT32 Node, Length, At;
  UINT64 Start, Size;
  BOOLEAN Found = FALSE;

  if ((Fdt == NULL) || (Limit <= Base) || (FdtCheckHeader (Fdt) != 0) ||
      !MadridWideCells (Fdt, 0)) {
    return FALSE;
  }
  // Both Madrid and the ArmVirt fixture use 64-bit base/size tuples.
  FdtForEachSubnode (Node, Fdt, 0) {
    if (!MadridMemoryNode (Fdt, Node)) {
      continue;
    }
    Prop = FdtGetProperty (Fdt, Node, "reg", &Length);
    if ((Prop == NULL) || (Length <= 0) || (Length % 16)) {
      return FALSE;
    }
    for (At = 0; At < Length; At += 16) {
      Start = Fdt64ToCpu (ReadUnaligned64 ((CONST UINT64 *)(Prop->Data + At)));
      Size  = Fdt64ToCpu (ReadUnaligned64 ((CONST UINT64 *)(Prop->Data + At + 8)));
      if (!Size || (Start > MAX_UINT64 - Size)) {
        return FALSE;
      }
      if ((Start < Limit) && (Start + Size > Base)) {
        if (Found || !MadridActiveNode (Fdt, Node) ||
            (Start > Base) || (Start + Size < Limit)) {
          return FALSE;
        }
        Found = TRUE;
      }
    }
  }
  return (BOOLEAN)(Found && (Node == -FDT_ERR_NOTFOUND));
}

// The stock Android nodes use underscores, the board DTS uses hyphens.
// Accept either spelling and an optional unit address, never a prefix.
STATIC BOOLEAN
MadridNameMatches (CONST CHAR8 *Actual, INT32 Length, CONST CHAR8 *Name)
{
  INT32 At;
  for (At = 0; At < Length && Actual[At] != '@'; ++At) {
    if (!Name[At] || (Name[At] != ((Actual[At] == '_') ? '-' : Actual[At]))) {
      return FALSE;
    }
  }
  return (BOOLEAN)((At > 0) && !Name[At]);
}

STATIC BOOLEAN
MadridTreeRange (CONST VOID *Fdt, UINT64 Base, UINT64 Limit, UINT64 *Leases)
{
  CONST FDT_PROPERTY *Prop;
  CONST CHAR8 *Name;
  INT32 Node, Parent, Length, At, NameLength;
  INT32 Far = -1;
  INTN Index, Count;
  UINTN I, Request;
  UINT64 Start, Size;

  if ((Leases == NULL) || !MadridDram (Fdt, Base, Limit)) {
    return FALSE;
  }
  ZeroMem (Leases, sizeof (UINT64) * ARRAY_SIZE (mMadridRequests));
  Count = FdtGetNumberOfReserveMapEntries (Fdt);
  if ((Count < 0) || (Count > 65536)) {
    return FALSE;
  }
  Parent = FdtPathOffset (Fdt, "/reserved-memory");
  if ((Parent < 0) || !MadridWideCells (Fdt, Parent) ||
      (FdtGetProperty (Fdt, Parent, "ranges", &Length) == NULL) || (Length != 0)) {
    return FALSE;
  }
  // First validate each firmware-resolved allocation against the constraints
  // of that exact Madrid request. A missing record is not spare memory.
  FdtForEachSubnode (Node, Fdt, Parent) {
    if (!MadridActiveNode (Fdt, Node)) {
      continue;
    }
    Name = FdtGetName ((VOID *)Fdt, Node, &NameLength);
    if ((Name == NULL) || (NameLength <= 0)) {
      return FALSE;
    }
    if ((NameLength == sizeof ("fastrpc_far_region") - 1) &&
        (CompareMem (Name, "fastrpc_far_region", NameLength) == 0)) {
      if ((Far >= 0) || !MadridFar (Fdt, Node)) {
        return FALSE;
      }
      Far = Node;
      continue;
    }
    for (Request = 0; Request < ARRAY_SIZE (mMadridRequests); ++Request) {
      if (MadridNameMatches (Name, NameLength, mMadridRequests[Request].Name)) {
        break;
      }
    }
    Prop = FdtGetProperty (Fdt, Node, "reg", &Length);
    if ((Prop == NULL) || (Length <= 0) || (Length % 16)) {
      return FALSE;
    }
    for (At = 0; At < Length; At += 16) {
      Start = Fdt64ToCpu (ReadUnaligned64 ((CONST UINT64 *)(Prop->Data + At)));
      Size  = Fdt64ToCpu (ReadUnaligned64 ((CONST UINT64 *)(Prop->Data + At + 8)));
      if (!Size || (Start > MAX_UINT64 - Size) || ((Start < Limit) && (Start + Size > Base))) {
        return FALSE;
      }
      if (Request < ARRAY_SIZE (mMadridRequests)) {
        if (Leases[Request] || !MadridEnabled (Fdt, Node) ||
            (Length != 16) || (Size != mMadridRequests[Request].Size) ||
            (Start % mMadridRequests[Request].Alignment) || (Start < mMadridRequests[Request].Low) ||
            (Start + Size > mMadridRequests[Request].End) || !MadridOutsideReserved (Start, Size) ||
            ((Start < (UINTN)Fdt + FdtTotalSize (Fdt)) && (Start + Size > (UINTN)Fdt)) ||
            !MadridDram (Fdt, Start, Start + Size)) {
          return FALSE;
        }
        Leases[Request] = Start;
      }
    }
  }
  if (Node != -FDT_ERR_NOTFOUND) {
    return FALSE;
  }
  // The binary reservation map is independent of the reserved-memory node.
  for (Index = 0; Index < Count; ++Index) {
    if ((FdtGetReserveMapEntry (Fdt, Index, &Start, &Size) != 0) || !Size ||
        (Start > MAX_UINT64 - Size) || ((Start < Limit) && (Start + Size > Base))) {
      return FALSE;
    }
    for (I = 0; I < ARRAY_SIZE (mMadridRequests); ++I) {
      if ((Start < Leases[I] + mMadridRequests[I].Size) && (Start + Size > Leases[I])) {
        return FALSE;
      }
    }
  }
  // The tree is immutable for the entire handoff. Check the resolved regions
  // against every other active reg, including extra firmware reservations.
  for (I = 0; I < ARRAY_SIZE (mMadridRequests); ++I) {
    if (!Leases[I]) {
      return FALSE;
    }
    FdtForEachSubnode (Node, Fdt, Parent) {
      if ((Node == Far) || !MadridActiveNode (Fdt, Node)) {
        continue;
      }
      Name = FdtGetName ((VOID *)Fdt, Node, &NameLength);
      if ((Name == NULL) || (NameLength <= 0)) {
        return FALSE;
      }
      if (MadridNameMatches (Name, NameLength, mMadridRequests[I].Name)) {
        continue;
      }
      Prop = FdtGetProperty (Fdt, Node, "reg", &Length);
      if ((Prop == NULL) || (Length <= 0) || (Length % 16)) {
        return FALSE;
      }
      for (At = 0; At < Length; At += 16) {
        Start = Fdt64ToCpu (ReadUnaligned64 ((CONST UINT64 *)(Prop->Data + At)));
        Size  = Fdt64ToCpu (ReadUnaligned64 ((CONST UINT64 *)(Prop->Data + At + 8)));
        if ((Start < Leases[I] + mMadridRequests[I].Size) && (Start + Size > Leases[I])) {
          return FALSE;
        }
      }
    }
    if (Node != -FDT_ERR_NOTFOUND) {
      return FALSE;
    }
  }
  return TRUE;
}

#endif
