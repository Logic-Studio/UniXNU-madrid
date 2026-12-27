// Disposable ArmVirtQemu application. Never part of Madrid firmware or a release payload.
#include <Uefi.h>
#include <PiDxe.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/SerialPortLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/LoadedImage.h>
#include "MadridPayload.h"

#define LOG(Message) SerialPortWrite ((UINT8 *)(Message "\r\n"), sizeof (Message "\r\n") - 1)
#define CHECK(Condition) do { if (!(Condition)) { LOG ("MADRID-RAMDISK FAIL " #Condition); return EFI_ABORTED; } } while (0)

EFI_STATUS EFIAPI
UefiMain (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  STATIC CONST EFI_GUID DiskGuid = {
    0xa9c6827c, 0x1bd8, 0x410c, { 0x88, 0x5a, 0xc4, 0x65, 0x00, 0xf7, 0xd8, 0x36 }
  };
  STATIC CONST EFI_GUID TestGuid = {
    0xd5787131, 0xe172, 0x4b67, { 0x88, 0x9f, 0x26, 0x6f, 0x63, 0xf1, 0xfd, 0x21 }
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
  UINT8 Sample[48] = { 'U', 'N', 'X', 'N', 'F', 'A', 'T', '1' };

  Proof = GetFirstGuidHob (&TestGuid);
  CHECK (Proof != NULL && GET_GUID_HOB_DATA_SIZE (Proof) == sizeof (Metadata));
  CopyMem (Metadata, GET_GUID_HOB_DATA (Proof), sizeof (Metadata));
  Proof = GetFirstGuidHob (&mMadridPayloadGuid);
  CHECK (Proof != NULL && GET_GUID_HOB_DATA_SIZE (Proof) == sizeof (Payload));
  CopyMem (&Payload, GET_GUID_HOB_DATA (Proof), sizeof (Payload));
  CHECK (Payload.Start == 0x60000000 && Payload.End > Payload.Start);
  CHECK (MadridPayload (Payload.Start, Payload.End, 0x40000000, 4096));
  CHECK (!MadridPayload (Payload.Start, Payload.End - 8, 0x40000000, 4096));
  CHECK (!MadridPayload (0x60001000, 0x60002000, 0x40000000, 4096));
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
