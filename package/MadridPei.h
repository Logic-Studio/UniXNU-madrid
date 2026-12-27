/** Optional Madrid PEI producer for an independently placed, reserved payload.
    This helper never allocates pages, adopts pointers from the DT, or reads
    payload contents. The caller owns the complete immutable FDT copy and
    supplies the actual property pointers from its validated /chosen node.
    SPDX-License-Identifier: BSD-2-Clause
**/
#ifndef MADRID_PEI_H_
#define MADRID_PEI_H_

#include <PiPei.h>
#include <Library/BaseMemoryLib.h>
#include "MadridAllocation.h"

STATIC UINT64
MadridPeiCell (CONST VOID *Data, INT32 Bytes)
{
  UINT64 Wide;
  UINT32 Narrow;

  if (Bytes == 8) {
    CopyMem (&Wide, Data, sizeof (Wide));
    return SwapBytes64 (Wide);
  }
  CopyMem (&Narrow, Data, sizeof (Narrow));
  return SwapBytes32 (Narrow);
}

// Placement must come from the trusted platform loader, including the
// unrounded end. Neither field may be derived from an untrusted /chosen.
// Call after DRAM discovery, resolution of platform carve-outs, and creation
// of the unique reserved allocation HOB. The DXE revalidates all inputs.
STATIC EFI_STATUS
MadridPublishPayload (CONST MADRID_PAYLOAD_HOB *Placement,
                      CONST VOID *Tree, UINTN TreeSize,
                      CONST VOID *StartCell, INT32 StartLength,
                      CONST VOID *EndCell, INT32 EndLength)
{
  MADRID_PAYLOAD_HOB Payload;
  UINTN Base = (UINTN)Tree;

  if ((Placement == NULL) || (Tree == NULL) || (Base & 7) ||
      (StartCell == NULL) || (EndCell == NULL) ||
      (StartLength != EndLength) || ((StartLength != 4) && (StartLength != 8))) {
    return EFI_INVALID_PARAMETER;
  }
  CopyMem (&Payload, Placement, sizeof (Payload));
  if (!MadridRange (Payload.Start, Payload.End, Base, TreeSize) ||
      ((UINTN)StartCell < Base) || ((UINTN)EndCell < Base) ||
      ((UINTN)StartCell > Base + TreeSize - (UINTN)StartLength) ||
      ((UINTN)EndCell > Base + TreeSize - (UINTN)EndLength) ||
      (MadridPeiCell (StartCell, StartLength) != Payload.Start) ||
      (MadridPeiCell (EndCell, EndLength) != Payload.End)) {
    return EFI_COMPROMISED_DATA;
  }
  if (GetFirstGuidHob (&mMadridPayloadGuid) != NULL) {
    return EFI_ALREADY_STARTED;
  }
  if (!MadridReservedAllocation (Payload.Start, Payload.End)) {
    return EFI_NOT_FOUND;
  }
  if (BuildGuidDataHob (&mMadridPayloadGuid, &Payload, sizeof (Payload)) == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }
  return EFI_SUCCESS;
}

#endif
