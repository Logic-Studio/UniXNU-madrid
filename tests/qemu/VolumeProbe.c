// Disposable ArmVirtQemu application. Never part of Madrid firmware or a release payload.
#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/SerialPortLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/LoadedImage.h>

#define LOG(Message) SerialPortWrite ((UINT8 *)(Message "\r\n"), sizeof (Message "\r\n") - 1)
#define CHECK(Condition) do { if (!(Condition)) { LOG ("MADRID-RAMDISK FAIL " #Condition); return EFI_ABORTED; } } while (0)

EFI_STATUS EFIAPI
UefiMain (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  STATIC CONST EFI_GUID DiskGuid = {
    0xa9c6827c, 0x1bd8, 0x410c, { 0x88, 0x5a, 0xc4, 0x65, 0x00, 0xf7, 0xd8, 0x36 }
  };
  EFI_LOADED_IMAGE_PROTOCOL *Loaded;
  EFI_DEVICE_PATH_PROTOCOL *Device, *Path;
  EFI_BLOCK_IO_PROTOCOL *Io;
  EFI_BLOCK_IO_MEDIA *Media;
  EFI_HANDLE Next = NULL;
  EFI_STATUS Status;
  UINT8 Pair[1024], Separate[1024];
  UINT32 Id, Crc;
  CONST UINT64 *Header;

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

  // Only the test PEI adapter reserves this synthetic control page. The fourth
  // word is a host-calculated reference for the read crossing the 1 MiB split.
  Header = (CONST UINT64 *)(UINTN)0xa70ff000;
  CHECK (Header[3] == Crc);
  LOG ("MADRID-RAMDISK LBA 2047+2 CRC and bounds PASS");
  if (CompareMem (Header, "UNXNRDK1", 8) == 0) {
    LOG ("MADRID-RAMDISK mailbox PASS");
  } else {
    CHECK (CompareMem (Header, "MADRIDDT", 8) == 0);
    LOG ("MADRID-RAMDISK chosen PASS");
  }

  Path = FileDevicePath (Loaded->DeviceHandle, L"\\EFI\\BOOT\\UNIXNU.EFI");
  CHECK (Path != NULL);
  Status = gBS->LoadImage (FALSE, Image, Path, NULL, 0, &Next);
  FreePool (Path);
  CHECK (!EFI_ERROR (Status));
  LOG ("MADRID-RAMDISK FAT application PASS");
  return gBS->StartImage (Next, NULL, NULL);
}
