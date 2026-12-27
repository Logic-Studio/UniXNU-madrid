/** Private PEI -> DXE contract. Neither field is an untrusted FDT pointer.
    The PEI producer knows these bounds from its own payload allocation.
    SPDX-License-Identifier: BSD-2-Clause
**/
#ifndef MADRID_HANDOFF_H_
#define MADRID_HANDOFF_H_

STATIC CONST EFI_GUID mMadridPayloadGuid = {
  0x374e9c21, 0x5cd4, 0x4286, { 0xb3, 0x06, 0xe3, 0x33, 0xb6, 0xd7, 0xe4, 0x12 }
};

typedef struct {
  UINT64 Start;
  UINT64 End;    // Exclusive, before page rounding
} MADRID_PAYLOAD_HOB;

#endif
