/** Madrid read-only initrd policy. The incoming FDT belongs to the platform.
    The allocation HOB must be produced by trusted firmware which owns the
    entire payload, including page padding. Never infer ownership from a DT.
    SPDX-License-Identifier: BSD-2-Clause
**/
#ifndef MADRID_PAYLOAD_H_
#define MADRID_PAYLOAD_H_

#include <PiDxe.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/HobLib.h>
#include "MadridHandoff.h"
#include "MadridLiveMemory.h"

STATIC BOOLEAN
MadridRange (UINT64 Start, UINT64 End, UINT64 Tree, UINT64 TreeSize)
{
  UINT64 Limit;

  if ((Start & (EFI_PAGE_SIZE - 1)) || (End <= Start) ||
      (End - Start < 48) || (End - Start > SIZE_256MB) ||
      (End > MAX_UINT64 - (EFI_PAGE_SIZE - 1)) ||
      (TreeSize < 40) || (TreeSize > SIZE_16MB) || !MadridOutsideReserved (Tree, TreeSize)) {
    return FALSE;
  }
  Limit = (End + EFI_PAGE_SIZE - 1) & ~((UINT64)EFI_PAGE_SIZE - 1);
  return MadridOutsideReserved (Start, Limit - Start) &&
         ((Tree >= Limit) || (Tree + TreeSize <= Start));
}

// A generic reserved region could be an unrelated DMA buffer. Accept only
// one dedicated allocation with the exact base and rounded size.
STATIC BOOLEAN
MadridAllocation (UINT64 Start, UINT64 End)
{
  EFI_HOB_MEMORY_ALLOCATION *Hob;
  EFI_HOB_GUID_TYPE *Owner;
  MADRID_PAYLOAD_HOB Payload;
  UINT64 Limit;
  BOOLEAN Found = FALSE;

  Owner = GetFirstGuidHob (&mMadridPayloadGuid);
  if ((Owner == NULL) || (GET_GUID_HOB_DATA_SIZE (Owner) != sizeof (Payload)) ||
      (GetNextGuidHob (&mMadridPayloadGuid, GET_NEXT_HOB (Owner)) != NULL)) {
    return FALSE;
  }
  CopyMem (&Payload, GET_GUID_HOB_DATA (Owner), sizeof (Payload));
  if ((Payload.Start != Start) || (Payload.End != End)) {
    return FALSE;
  }
  Limit = (End + EFI_PAGE_SIZE - 1) & ~((UINT64)EFI_PAGE_SIZE - 1);
  for (Hob = GetFirstHob (EFI_HOB_TYPE_MEMORY_ALLOCATION);
       Hob != NULL;
       Hob = GetNextHob (EFI_HOB_TYPE_MEMORY_ALLOCATION, GET_NEXT_HOB (Hob))) {
    UINT64 Base, Bytes;
    if (GET_HOB_LENGTH (Hob) < sizeof (*Hob)) {
      return FALSE;
    }
    Base = Hob->AllocDescriptor.MemoryBaseAddress;
    Bytes = Hob->AllocDescriptor.MemoryLength;
    if (Base > MAX_UINT64 - Bytes) {
      return FALSE;
    }
    if ((Base < Limit) && (Base + Bytes > Start)) {
      if (Found || (Hob->AllocDescriptor.MemoryType != EfiReservedMemoryType) ||
          (Base != Start) || (Bytes != Limit - Start)) {
        return FALSE;
      }
      Found = TRUE;
    }
  }
  return Found;
}

// Validate the whole table before exposing the block device. The standard
// UEFI decompressor still checks and decodes each chunk when it is read.
STATIC BOOLEAN
MadridPacked (CONST UINT8 *Data, UINT64 Bytes)
{
  UINT64 Logical, Pos, End, Padded;
  UINT32 Count, Index, Expected, Length;
  CONST UINT32 Step = 1024 * 1024;

  if ((Bytes < 48) || (Bytes > SIZE_256MB) || (CompareMem (Data, "UNXNFAT1", 8) != 0)) {
    return FALSE;
  }
  Logical = ReadUnaligned64 ((CONST UINT64 *)(Data + 8));
  Count   = ReadUnaligned32 ((CONST UINT32 *)(Data + 20));
  if ((Logical == 0) || (Logical > SIZE_1GB) || (Logical % 512) ||
      (ReadUnaligned32 ((CONST UINT32 *)(Data + 16)) != Step) ||
      (Count != (Logical + Step - 1) / Step)) {
    return FALSE;
  }
  Pos = 24 + (UINT64)Count * 8;
  if (Pos > Bytes) {
    return FALSE;
  }
  for (Index = 0; Index < Count; ++Index) {
    Length = ReadUnaligned32 ((CONST UINT32 *)(Data + 28 + Index * 8));
    if ((ReadUnaligned32 ((CONST UINT32 *)(Data + 24 + Index * 8)) != Pos) ||
        (Length <= 8) || (Length > Bytes - Pos)) {
      return FALSE;
    }
    Expected = (UINT32)MIN (Logical - (UINT64)Index * Step, Step);
    if ((ReadUnaligned32 ((CONST UINT32 *)(Data + Pos)) != Length - 8) ||
        (ReadUnaligned32 ((CONST UINT32 *)(Data + Pos + 4)) != Expected)) {
      return FALSE;
    }
    End = Pos + Length;
    Pos = (End + 7) & ~7ULL;
    if ((Pos > Bytes) || !IsZeroBuffer (Data + End, (UINTN)(Pos - End))) {
      return FALSE;
    }
  }
  Padded = (Pos + EFI_PAGE_SIZE - 1) & ~((UINT64)EFI_PAGE_SIZE - 1);
  return (Pos == Bytes) || ((Padded == Bytes) && IsZeroBuffer (Data + Pos, (UINTN)(Bytes - Pos)));
}

STATIC BOOLEAN
MadridPayload (UINT64 Start, UINT64 End, UINT64 Tree, UINT64 TreeSize)
{
  UINT64 Limit, Leases[ARRAY_SIZE (mMadridRequests)];
  CONST VOID *Fdt = (CONST VOID *)(UINTN)Tree;

  if (!MadridRange (Start, End, Tree, TreeSize) || !MadridAllocation (Start, End)) {
    return FALSE;
  }
  Limit = (End + EFI_PAGE_SIZE - 1) & ~((UINT64)EFI_PAGE_SIZE - 1);
  return MadridLiveRange (Tree, TreeSize, FALSE) &&
         (FdtTotalSize (Fdt) == TreeSize) && MadridTreeRange (Fdt, Start, Limit, Leases) &&
         MadridLiveMap (Start, Limit - Start, TRUE, Leases) &&
         MadridPacked ((CONST UINT8 *)(UINTN)Start, End - Start);
}

#endif
