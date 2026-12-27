/** Shared checks for a platform-owned payload. No allocation or HOB creation.
    SPDX-License-Identifier: BSD-2-Clause
**/
#ifndef MADRID_ALLOCATION_H_
#define MADRID_ALLOCATION_H_

#include <Library/BaseLib.h>
#include <Library/HobLib.h>
#include "MadridHandoff.h"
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

// The complete page-rounded allocation must be present exactly once. The
// platform retains responsibility for the origin and purpose of these pages.
STATIC BOOLEAN
MadridReservedAllocation (UINT64 Start, UINT64 End)
{
  EFI_HOB_MEMORY_ALLOCATION *Hob;
  UINT64 Limit;
  BOOLEAN Found = FALSE;

  if (!Start || (Start & (EFI_PAGE_SIZE - 1)) || (End <= Start) ||
      (End > MAX_UINT64 - (EFI_PAGE_SIZE - 1))) {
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

#endif
