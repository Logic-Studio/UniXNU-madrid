// Disposable ArmVirtQemu application. Never part of Madrid firmware or a release payload.
#include <Uefi.h>
#include <PiDxe.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/SerialPortLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/FirmwareVolume2.h>
#include <Protocol/LoadedImage.h>
// Only the independent probe uses the older edk2 FdtLib spelling.
#define FdtNodeOffsetByPropValue FdtNodeOffsetByPropertyValue
#include "MadridPayload.h"
#include "ExpectedDxe.h"

#define LOG(Message) SerialPortWrite ((UINT8 *)(Message "\r\n"), sizeof (Message "\r\n") - 1)
#define CHECK(Condition) do { if (!(Condition)) { LOG ("MADRID-RAMDISK FAIL " #Condition); return EFI_ABORTED; } } while (0)

// Compare the complete unrelocated PE section, not a running image, with
// the actual Mu RELEASE binary carried by this disposable test application.
STATIC BOOLEAN
CompareDriver (VOID)
{
  STATIC CONST EFI_GUID FileGuid = {
    0x75ca63ad, 0xfbae, 0x4a06, { 0x92, 0xa0, 0xf9, 0x37, 0xc6, 0x71, 0x25, 0x1d }
  };
  EFI_HANDLE *Handles = NULL;
  EFI_FIRMWARE_VOLUME2_PROTOCOL *Volume;
  UINTN Count, Index, Found = 0;
  EFI_STATUS Status;
  BOOLEAN Valid = TRUE;

  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiFirmwareVolume2ProtocolGuid, NULL, &Count, &Handles);
  if (EFI_ERROR (Status)) {
    return FALSE;
  }
  for (Index = 0; Index < Count; ++Index) {
    VOID *Buffer = NULL;
    UINT32 Auth;
    UINTN Bytes = 0;

    Status = gBS->HandleProtocol (Handles[Index], &gEfiFirmwareVolume2ProtocolGuid, (VOID **)&Volume);
    if (EFI_ERROR (Status)) {
      Valid = FALSE;
      break;
    }
    Status = Volume->ReadSection (Volume, &FileGuid, EFI_SECTION_PE32, 0, &Buffer, &Bytes, &Auth);
    if (Status == EFI_NOT_FOUND) {
      continue;
    }
    if ((Status != EFI_SUCCESS) || (Buffer == NULL)) {
      Valid = FALSE;
      break;
    }
    ++Found;
    if ((Bytes != sizeof (mExpectedDxe)) || (CompareMem (Buffer, mExpectedDxe, Bytes) != 0)) {
      Valid = FALSE;
    }
    FreePool (Buffer);
  }
  FreePool (Handles);
  return Valid && (Found == 1);
}

// Retain a private snapshot in this disposable QEMU guest. The host can
// read it via QMP after the EL1 guest has executed. Nothing on disk is writable.
STATIC BOOLEAN
CaptureHandoff (CONST VOID *Fdt, UINTN TreeBytes)
{
  CONST UINT8 *First = GetHobList ();
  CONST EFI_HOB_GENERIC_HEADER *Header;
  UINTN HobBytes = 0, MapBytes, MapKey, Stride, Total;
  UINT32 Version, Crc;
  UINT8 *Buffer, *Map;
  UINT64 Info[6];
  CHAR8 Line[96];

  if (!First || !TreeBytes || (TreeBytes > SIZE_1MB) || (TreeBytes & 7)) {
    return FALSE;
  }
  do {
    Header = (CONST EFI_HOB_GENERIC_HEADER *)(First + HobBytes);
    if ((Header->HobLength < sizeof (*Header)) || (Header->HobLength & 7) ||
        (HobBytes + Header->HobLength > SIZE_1MB)) {
      return FALSE;
    }
    HobBytes += Header->HobLength;
  } while (Header->HobType != EFI_HOB_TYPE_END_OF_HOB_LIST);

  Buffer = AllocateReservedPages (EFI_SIZE_TO_PAGES (SIZE_4MB));
  if (Buffer == NULL) {
    return FALSE;
  }
  CopyMem (Buffer + sizeof (Info), First, HobBytes);
  CopyMem (Buffer + sizeof (Info) + HobBytes, Fdt, TreeBytes);
  Map = Buffer + sizeof (Info) + HobBytes + TreeBytes;
  MapBytes = SIZE_4MB - (UINTN)(Map - Buffer);
  if (EFI_ERROR (gBS->GetMemoryMap (&MapBytes, (EFI_MEMORY_DESCRIPTOR *)Map,
                                    &MapKey, &Stride, &Version))) {
    return FALSE;
  }
  Info[0] = HobBytes;
  Info[1] = TreeBytes;
  Info[2] = MapBytes;
  Info[3] = Stride;
  Info[4] = Version;
  Info[5] = (UINTN)Fdt;
  CopyMem (Buffer, Info, sizeof (Info));
  Total = (UINTN)(Map - Buffer) + MapBytes;
  if (EFI_ERROR (gBS->CalculateCrc32 (Buffer, Total, &Crc))) {
    return FALSE;
  }
  SerialPortWrite ((UINT8 *)Line, AsciiSPrint (Line, sizeof (Line),
                   "MADRID-SNAPSHOT %016Lx %08x %08x\r\n", (UINT64)(UINTN)Buffer, (UINT32)Total, Crc));
  return TRUE;
}

EFI_STATUS EFIAPI
UefiMain (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  STATIC CONST EFI_GUID DiskGuid = {
    0xa9c6827c, 0x1bd8, 0x410c, { 0x88, 0x5a, 0xc4, 0x65, 0x00, 0xf7, 0xd8, 0x36 }
  };
  STATIC CONST EFI_GUID TestGuid = {
    0xd5787131, 0xe172, 0x4b67, { 0x88, 0x9f, 0x26, 0x6f, 0x63, 0xf1, 0xfd, 0x21 }
  };
  STATIC CONST EFI_GUID EntryArg = {
    0xdaee82e6, 0x8090, 0x4e72, { 0xbf, 0xb9, 0x78, 0xc1, 0x3c, 0xd4, 0xe3, 0x59 }
  };
  EFI_LOADED_IMAGE_PROTOCOL *Loaded;
  EFI_DEVICE_PATH_PROTOCOL *Device, *Path;
  EFI_BLOCK_IO_PROTOCOL *Io;
  EFI_BLOCK_IO_MEDIA *Media;
  EFI_HANDLE Next = NULL;
  EFI_STATUS Status;
  UINT8 Pair[1024], Separate[1024];
  UINT32 Id, Crc;
  EFI_HOB_GUID_TYPE *Proof;
  MADRID_PAYLOAD_HOB Payload;
  UINT32 Metadata[2];
  UINT64 Tree, Limit, Cells[2];
  UINT64 Leases[ARRAY_SIZE (mMadridRequests)];
  UINTN TreeBytes;
  VOID *Copy;
  INT32 Node;
  EFI_MEMORY_DESCRIPTOR Map[2];
  UINT8 Sample[48] = { 'U', 'N', 'X', 'N', 'F', 'A', 'T', '1' };

  CHECK (CompareDriver ());
  LOG ("MADRID-DXE Mu RELEASE PE32 byte comparison PASS");
  LOG ("MADRID-DXE Mu RELEASE SHA256 " EXPECTED_DXE_SHA256);
  Proof = GetFirstGuidHob (&TestGuid);
  CHECK (Proof != NULL && GET_GUID_HOB_DATA_SIZE (Proof) == sizeof (Metadata));
  LOG ("MADRID-RAMDISK PEI independent placement and replay checks PASS");
  CopyMem (Metadata, GET_GUID_HOB_DATA (Proof), sizeof (Metadata));
  Proof = GetFirstGuidHob (&mMadridPayloadGuid);
  CHECK (Proof != NULL && GET_GUID_HOB_DATA_SIZE (Proof) == sizeof (Payload));
  CopyMem (&Payload, GET_GUID_HOB_DATA (Proof), sizeof (Payload));
  CHECK (Payload.Start == 0x60000000 && Payload.End > Payload.Start);
  Proof = GetFirstGuidHob (&EntryArg);
  CHECK (Proof != NULL && GET_GUID_HOB_DATA_SIZE (Proof) == sizeof (Tree));
  CopyMem (&Tree, GET_GUID_HOB_DATA (Proof), sizeof (Tree));
  CHECK (MadridLiveRange (Tree, 40, FALSE));
  TreeBytes = FdtTotalSize ((VOID *)(UINTN)Tree);
  CHECK (TreeBytes <= SIZE_16MB && MadridLiveRange (Tree, TreeBytes, FALSE));
  CHECK (MadridPayload (Payload.Start, Payload.End, Tree, TreeBytes));
  LOG ("MADRID-DXE live handoff accepted");
  CHECK (CaptureHandoff ((CONST VOID *)(UINTN)Tree, TreeBytes));
  LOG ("MADRID-RAMDISK PI list, FDT and memory map captured");
  CHECK (!MadridPayload (Payload.Start, Payload.End - 8, Tree, TreeBytes));
  CHECK (!MadridPayload (0x60001000, 0x60002000, Tree, TreeBytes));
  // Pure arithmetic. The legacy address is outside the VM's RAM.
  CHECK (!MadridRange (0xa70ff000, 0xa7100000, 0x40000000, 4096));
  CHECK (!MadridRange (0xa13ff000, 0xa1400001, 0x40000000, 4096));
  CHECK (!MadridRange (0x60000100, 0x60002000, 0x40000000, 4096));
  CHECK (!MadridRange (0x60000000, 0x60000020, 0x40000000, 4096));
  CHECK (!MadridRange (0x60000000, 0x60000040, 0x60000ff0, 4096));
  CHECK (!MadridRange (MAX_UINT64 - 4095, MAX_UINT64, 0x40000000, 4096));
  CHECK (!MadridRange (0x60000000, 0x60001000, MAX_UINT64 - 39, 4096));
  CHECK (MadridRange (0x160000000ULL, 0x160001000ULL, 0x40000000, 4096));
  LOG ("MADRID-RAMDISK ownership, overlap and overflow PASS");

  Limit = (Payload.End + 4095) & ~4095ULL;
  CHECK (MadridLiveRange (Payload.Start, Limit - Payload.Start, TRUE));
  ZeroMem (Map, sizeof (Map));
  Map[0].Type = EfiReservedMemoryType;
  Map[0].PhysicalStart = Payload.Start;
  Map[0].NumberOfPages = (Limit - Payload.Start) / EFI_PAGE_SIZE;
  Map[1] = Map[0];
  Map[1].PhysicalStart = Limit;
  CHECK (MadridMapCovers (Map, sizeof (Map), sizeof (Map[0]), 1, Payload.Start, Limit - Payload.Start, TRUE));
  CHECK (!MadridMapCovers (Map, sizeof (Map), sizeof (Map[0]), 1, Payload.Start, Limit - Payload.Start + 1, TRUE));
  Map[1].PhysicalStart -= EFI_PAGE_SIZE;
  CHECK (!MadridMapCovers (Map, sizeof (Map), sizeof (Map[0]), 1, Payload.Start, Limit - Payload.Start, TRUE));
  Map[0].Attribute = EFI_MEMORY_RUNTIME;
  CHECK (!MadridMapCovers (Map, sizeof (Map[0]), sizeof (Map[0]), 1, Payload.Start, 4096, TRUE));
  Map[0].Attribute = 0;
  Map[0].Type = EfiBootServicesData;
  CHECK (!MadridMapCovers (Map, sizeof (Map[0]), sizeof (Map[0]), 1, Payload.Start, 4096, TRUE));
  CHECK (MadridMapCovers (Map, sizeof (Map[0]), sizeof (Map[0]), 1, Payload.Start, 4096, FALSE));
  CHECK (!MadridMapCovers (Map, sizeof (Map[0]), 0, 1, Payload.Start, 4096, FALSE));
  CHECK (!MadridMapCovers (Map, sizeof (Map[0]), sizeof (Map[0]), 2, Payload.Start, 4096, FALSE));
  LOG ("MADRID-RAMDISK live EFI descriptor and reserved pages PASS");

  // Negative FDT cases are confined to a private copy in the test application.
  Copy = AllocatePool (TreeBytes + 4096);
  CHECK (Copy != NULL && FdtOpenInto ((VOID *)(UINTN)Tree, Copy, (UINT32)TreeBytes + 4096) == 0);
  CHECK (MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  CHECK (ARRAY_SIZE (mMadridRequests) == 12);
  CHECK (MadridLiveMap (Payload.Start, Limit - Payload.Start, TRUE, Leases));
  CHECK (!MadridTreeRange (Copy, 0x9ffff000, 0xa0000001, Leases));
  Node = FdtPathOffset (Copy, "/reserved-memory/fastrpc_far_region");
  CHECK (Node >= 0 && MadridFar (Copy, Node));
  Cells[0] = SwapBytes64 (4096);
  CHECK (FdtSetProperty (Copy, Node, "size", Cells, sizeof (UINT64)) == 0);
  CHECK (!MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  CHECK (FdtDelProp (Copy, Node, "size") == 0);
  CHECK (MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  Node = FdtPathOffset (Copy, "/soc/remoteproc-cdsp@26300000/glink-edge/qcom,fastrpc/compute-cb@10");
  CHECK (Node >= 0 && FdtSetProperty (Copy, Node, "memory-region", Cells, sizeof (UINT32)) == 0);
  CHECK (!MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  CHECK (FdtOpenInto ((VOID *)(UINTN)Tree, Copy, (UINT32)TreeBytes + 4096) == 0);
  Node = FdtPathOffset (Copy, "/soc/remoteproc-cdsp@26300000/glink-edge/qcom,fastrpc");
  CHECK (Node >= 0 && FdtDelProp (Copy, Node, "#address-cells") == 0);
  CHECK (!MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  CHECK (FdtOpenInto ((VOID *)(UINTN)Tree, Copy, (UINT32)TreeBytes + 4096) == 0);
  CHECK (MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  LOG ("MADRID-RAMDISK FastRPC IOVA and physical reservations PASS");
  Node = FdtPathOffset (Copy, "/reserved-memory/test@62000000");
  CHECK (Node >= 0);
  Cells[0] = SwapBytes64 (Limit - 1);
  Cells[1] = SwapBytes64 (4096);
  CHECK (FdtSetProperty (Copy, Node, "reg", Cells, sizeof (Cells)) == 0);
  CHECK (!MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  Cells[0] = SwapBytes64 (Limit);
  CHECK (FdtSetProperty (Copy, Node, "reg", Cells, sizeof (Cells)) == 0);
  CHECK (MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  CHECK (FdtDelProp (Copy, Node, "reg") == 0);
  CHECK (FdtSetProperty (Copy, Node, "size", &Cells[1], sizeof (UINT64)) == 0);
  CHECK (!MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  CHECK (FdtOpenInto ((VOID *)(UINTN)Tree, Copy, (UINT32)TreeBytes + 4096) == 0);
  Node = FdtPathOffset (Copy, "/reserved-memory/adsp_heap_region@64000000");
  CHECK (Node >= 0 && FdtSetProperty (Copy, Node, "status", "disabled", sizeof ("disabled")) == 0);
  CHECK (!MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  CHECK (FdtSetProperty (Copy, Node, "status", "unknown", sizeof ("unknown")) == 0);
  CHECK (!MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  CHECK (FdtDelProp (Copy, Node, "status") == 0);
  Cells[0] = SwapBytes64 (0x64001000);
  Cells[1] = SwapBytes64 (0xc00000);
  CHECK (FdtSetProperty (Copy, Node, "reg", Cells, sizeof (Cells)) == 0);
  CHECK (!MadridTreeRange (Copy, Payload.Start, Limit, Leases));
  FreePool (Copy);
  LOG ("MADRID-RAMDISK FDT bank and reservation boundaries PASS");
  LOG ("MADRID-RAMDISK twelve resolved dynamic allocations PASS");

  // A one-chunk index with 1 byte of compressed data and 7 padding bytes.
  // Only test the table here. The real volume exercises the decompressor.
  Sample[9] = 2;
  Sample[18] = 16;
  Sample[20] = 1;
  Sample[24] = 32;
  Sample[28] = 9;
  Sample[32] = 1;
  Sample[37] = 2;
  CHECK (MadridPacked (Sample, sizeof (Sample)));
  Sample[47] = 1;
  CHECK (!MadridPacked (Sample, sizeof (Sample)));
  Sample[47] = 0;
  Sample[24] = 24;
  CHECK (!MadridPacked (Sample, sizeof (Sample)));
  Sample[24] = 32;
  Sample[28] = 255;
  CHECK (!MadridPacked (Sample, sizeof (Sample)));
  Sample[28] = 9;
  Sample[37] = 3;
  CHECK (!MadridPacked (Sample, sizeof (Sample)));
  LOG ("MADRID-RAMDISK packed table rejection PASS");

  CHECK (!EFI_ERROR (gBS->HandleProtocol (Image, &gEfiLoadedImageProtocolGuid, (VOID **)&Loaded)));
  CHECK (!EFI_ERROR (gBS->HandleProtocol (Loaded->DeviceHandle, &gEfiDevicePathProtocolGuid, (VOID **)&Device)));
  CHECK (DevicePathType (Device) == HARDWARE_DEVICE_PATH && DevicePathSubType (Device) == HW_VENDOR_DP);
  CHECK (DevicePathNodeLength (Device) == sizeof (VENDOR_DEVICE_PATH));
  CHECK (CompareGuid (&((VENDOR_DEVICE_PATH *)Device)->Guid, &DiskGuid));
  CHECK (IsDevicePathEnd (NextDevicePathNode (Device)));
  CHECK (!EFI_ERROR (gBS->HandleProtocol (Loaded->DeviceHandle, &gEfiBlockIoProtocolGuid, (VOID **)&Io)));
  Media = Io->Media;
  CHECK (Media != NULL && Media->ReadOnly && Media->MediaPresent && !Media->LogicalPartition);
  CHECK (Media->BlockSize == 512 && Media->LastBlock == 32767 && Media->IoAlign == 1);
  Id = Media->MediaId;
  LOG ("MADRID-RAMDISK vendor block 32768 x 512 read-only PASS");

  CHECK (Io->ReadBlocks (Io, Id, 2047, 1024, Pair) == EFI_SUCCESS);
  CHECK (Io->ReadBlocks (Io, Id, 2047, 512, Separate) == EFI_SUCCESS);
  CHECK (Io->ReadBlocks (Io, Id, 2048, 512, Separate + 512) == EFI_SUCCESS);
  CHECK (CompareMem (Pair, Separate, sizeof (Pair)) == 0 && CompareMem (Pair, Pair + 512, 512) != 0);
  CHECK (gBS->CalculateCrc32 (Pair, sizeof (Pair), &Crc) == EFI_SUCCESS);
  CHECK (Io->ReadBlocks (Io, Id + 1, 0, 512, Pair) == EFI_MEDIA_CHANGED);
  CHECK (Io->ReadBlocks (Io, Id, 0, 511, Pair) == EFI_BAD_BUFFER_SIZE);
  CHECK (Io->ReadBlocks (Io, Id, Media->LastBlock, 1024, Pair) == EFI_INVALID_PARAMETER);
  CHECK (Io->ReadBlocks (Io, Id, Media->LastBlock + 1, 512, Pair) == EFI_INVALID_PARAMETER);
  CHECK (Io->ReadBlocks (Io, Id, Media->LastBlock, 512, Pair) == EFI_SUCCESS);

  CHECK (Metadata[1] == Crc);
  LOG ("MADRID-RAMDISK LBA 2047+2 CRC and bounds PASS");
  if (Metadata[0] == 32) {
    LOG ("MADRID-RAMDISK chosen32 PASS");
  } else {
    CHECK (Metadata[0] == 64);
    LOG ("MADRID-RAMDISK chosen64 PASS");
  }

  Path = FileDevicePath (Loaded->DeviceHandle, L"\\EFI\\BOOT\\UNIXNU.EFI");
  CHECK (Path != NULL);
  Status = gBS->LoadImage (FALSE, Image, Path, NULL, 0, &Next);
  FreePool (Path);
  CHECK (!EFI_ERROR (Status));
  LOG ("MADRID-RAMDISK FAT application PASS");
  return gBS->StartImage (Next, NULL, NULL);
}
