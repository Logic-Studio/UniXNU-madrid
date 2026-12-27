// Disposable ArmVirt application, restricted to a synthetic QEMU PCI UFS host.
// Never install in a board image. No WriteBlocks, protocol reset or GPT repair.
#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/SerialPortLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/PciIo.h>
#include "MadridStorage.h"

#define LOG(Message) SerialPortWrite ((UINT8 *)(Message "\r\n"), sizeof (Message "\r\n") - 1)
#define CHECK(Expr) do { if (!(Expr)) { LOG ("MADRID-UFS FAIL " #Expr); return EFI_ABORTED; } } while (0)
#define SECTOR 4096u
#define CAPTURE (5u * SECTOR)

typedef struct {
  EFI_BLOCK_IO_PROTOCOL *Io;
  UINT32 Id;
  UINTN Reads;
} MEDIA;

STATIC EFI_HANDLE
ConnectTestController (VOID)
{
  EFI_HANDLE *Handles;
  EFI_HANDLE Controller = NULL;
  UINTN Count, Index;

  if (EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiPciIoProtocolGuid, NULL, &Count, &Handles))) {
    return NULL;
  }
  for (Index = 0; Index < Count; ++Index) {
    EFI_PCI_IO_PROTOCOL *Pci;
    UINT32 Id;
    if (!EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiPciIoProtocolGuid, (VOID **)&Pci)) &&
        !EFI_ERROR (Pci->Pci.Read (Pci, EfiPciIoWidthUint32, 0, 1, &Id)) &&
        (Id == 0x00131b36)) {
      if (Controller != NULL) {
        FreePool (Handles);
        return NULL;
      }
      Controller = Handles[Index];
    }
  }
  FreePool (Handles);
  if (Controller != NULL) {
    gBS->ConnectController (Controller, NULL, NULL, TRUE);
  }
  return Controller;
}

STATIC EFI_BLOCK_IO_PROTOCOL *
FindUnit (EFI_HANDLE Controller, UINT8 Lun)
{
  EFI_HANDLE *Handles;
  EFI_BLOCK_IO_PROTOCOL *Io, *Found = NULL;
  EFI_DEVICE_PATH_PROTOCOL *Parent = DevicePathFromHandle (Controller);
  UINTN Count, Index, Prefix;

  if ((Parent == NULL) ||
      EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiBlockIoProtocolGuid, NULL, &Count, &Handles))) {
    return NULL;
  }
  Prefix = GetDevicePathSize (Parent) - sizeof (EFI_DEVICE_PATH_PROTOCOL);
  for (Index = 0; Index < Count; ++Index) {
    EFI_DEVICE_PATH_PROTOCOL *Path = DevicePathFromHandle (Handles[Index]);
    UFS_DEVICE_PATH *Ufs;
    if ((Path == NULL) ||
        (GetDevicePathSize (Path) != Prefix + sizeof (UFS_DEVICE_PATH) + sizeof (EFI_DEVICE_PATH_PROTOCOL)) ||
        (CompareMem (Parent, Path, Prefix) != 0)) {
      continue;
    }
    Ufs = (UFS_DEVICE_PATH *)((UINT8 *)Path + Prefix);
    if ((DevicePathType (&Ufs->Header) != MESSAGING_DEVICE_PATH) ||
        (DevicePathSubType (&Ufs->Header) != MSG_UFS_DP) ||
        (DevicePathNodeLength (&Ufs->Header) != sizeof (*Ufs)) || (Ufs->Pun != 0) || (Ufs->Lun != Lun)) {
      continue;
    }
    if (EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiBlockIoProtocolGuid, (VOID **)&Io)) ||
        (Found != NULL)) {
      FreePool (Handles);
      return NULL;
    }
    Found = Io;
  }
  FreePool (Handles);
  return Found;
}

STATIC BOOLEAN
Capture (EFI_BLOCK_IO_PROTOCOL *Io, UINT32 Lun, UINT64 Last, CONST CHAR8 *Tag,
         UINT8 *Buffer, struct MadridGpt *Gpt)
{
  EFI_BLOCK_IO_MEDIA *Media;
  UINT32 Id;

  if ((Io == NULL) || (Io->Media == NULL)) {
    LOG ("MADRID-UFS FAIL no media");
    return FALSE;
  }
  Media = Io->Media;
  if (Media->LogicalPartition || !Media->MediaPresent || (Media->BlockSize != SECTOR) ||
      (Media->LastBlock != Last) || (Media->IoAlign > SECTOR)) {
    LOG ("MADRID-UFS FAIL unexpected media geometry");
    return FALSE;
  }
  Id = Media->MediaId;
  if (EFI_ERROR (Io->ReadBlocks (Io, Id, 1, CAPTURE, Buffer))) {
    LOG ("MADRID-UFS FAIL primary read");
    return FALSE;
  }
  if (EFI_ERROR (Io->ReadBlocks (Io, Id, Last - 4, CAPTURE, Buffer + CAPTURE))) {
    LOG ("MADRID-UFS FAIL backup read");
    return FALSE;
  }
  if ((CompareMem (Buffer + 56, Tag, 16) != 0) || (Id != Media->MediaId)) {
    LOG ("MADRID-UFS FAIL unexpected identity");
    return FALSE;
  }
  *Gpt = (struct MadridGpt) { Buffer, Buffer + CAPTURE, CAPTURE, CAPTURE, 1,
                              Media->LastBlock, Lun, Media->BlockSize };
  return TRUE;
}

STATIC bool
Read (void *Context, uint64_t Generation, unsigned Lun, uint64_t Lba, uint32_t Blocks, void *Buffer, size_t Bytes)
{
  MEDIA *Drive = Context;
  EFI_BLOCK_IO_PROTOCOL *Io = Drive->Io;

  if ((Generation != 1) || (Lun != 0) || (Drive->Id != Io->Media->MediaId) ||
      (Bytes != Blocks * SECTOR) ||
      !(((Lba == 4870151) && (Blocks == 4)) || ((Lba == 257824759) && (Blocks == 3)))) {
    return false;
  }
  ++Drive->Reads;
  return !EFI_ERROR (Io->ReadBlocks (Io, Drive->Id, Lba, Bytes, Buffer)) &&
         (Drive->Id == Io->Media->MediaId);
}

EFI_STATUS EFIAPI
UefiMain (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  EFI_HANDLE Controller, Next = NULL;
  EFI_LOADED_IMAGE_PROTOCOL *Loaded;
  EFI_DEVICE_PATH_PROTOCOL *Path;
  EFI_STATUS Status;
  MEDIA Drive;
  EFI_BLOCK_IO_PROTOCOL *BootIo;
  struct MadridGpt Data, Boot;
  struct MadridStorage Layout;
  UINT8 *Space, *Page;
  UINT16 Index[128];
  UINTN I;
  const UINT64 Last = (257824761ULL - 4870151ULL) / 4;

  Controller = ConnectTestController ();
  CHECK (Controller != NULL);
  LOG ("MADRID-UFS QEMU PCI 1b36:0013 PASS");
  Space = AllocatePages (24);
  CHECK (Space != NULL);
  Page = Space + 4 * CAPTURE;
  Drive.Io = FindUnit (Controller, 0);
  CHECK (Drive.Io != NULL);
  CHECK (Capture (Drive.Io, 0, 257824766, "MadridVirtDisk00", Space, &Data));
  Drive.Id = Drive.Io->Media->MediaId;
  Drive.Reads = 0;
  LOG ("MADRID-UFS LUN0 4096-byte primary and backup PASS");
  for (I = 1; I < 4; ++I) {
    CHECK (FindUnit (Controller, (UINT8)I) == NULL);
  }
  BootIo = FindUnit (Controller, 4);
  CHECK ((BootIo != NULL) && (BootIo != Drive.Io));
  LOG ("MADRID-UFS LUN4 after absent LUNs 1-3 PASS");
  CHECK (Capture (BootIo, 4, 200000, "MadridVirtDisk04", Space + 2 * CAPTURE, &Boot));
  LOG ("MADRID-UFS LUN4 4096-byte primary and backup PASS");

  // Damage private RAM copies only and require failure before any data read.
  Space[CAPTURE + 1] ^= 1;
  CHECK (!madrid_verify_storage (16, 1, &Data, &Boot, Index, 128, &Layout));
  Space[CAPTURE + 1] ^= 1;
  CHECK (!madrid_verify_storage (12, 1, &Data, &Boot, Index, 128, &Layout));
  CHECK (madrid_verify_storage (16, 1, &Data, &Boot, Index, 128, &Layout));
  CHECK (Layout.first_lba == 4870151 && Layout.last_lba == 257824761 && Layout.partition_index == 36);
  LOG ("MADRID-UFS sda36 and six slot budgets PASS");

  CHECK (madrid_userdata_read (&Layout, 1, 0, Read, &Drive, Page, 4 * SECTOR));
  for (I = 0; I < 4 * SECTOR; ++I) {
    CHECK (Page[I] == (UINT8)(0x41 + I / SECTOR));
  }
  CHECK (madrid_userdata_read (&Layout, 1, Last, Read, &Drive, Page, 4 * SECTOR));
  for (I = 0; I < 4 * SECTOR; ++I) {
    CHECK (Page[I] == (I < 3 * SECTOR ? (UINT8)(0x61 + I / SECTOR) : 0));
  }
  CHECK (!madrid_userdata_read (&Layout, 1, Last + 1, Read, &Drive, Page, 4 * SECTOR));
  CHECK (!madrid_userdata_read (&Layout, 2, 0, Read, &Drive, Page, 4 * SECTOR));
  CHECK (Drive.Reads == 2 && IsZeroBuffer (Page, 4 * SECTOR));
  FreePages (Space, 24);
  LOG ("MADRID-UFS 16KiB first, tail and stale generation PASS");

  CHECK (!EFI_ERROR (gBS->HandleProtocol (Image, &gEfiLoadedImageProtocolGuid, (VOID **)&Loaded)));
  Path = FileDevicePath (Loaded->DeviceHandle, L"\\EFI\\BOOT\\UNIXNU.EFI");
  CHECK (Path != NULL);
  Status = gBS->LoadImage (FALSE, Image, Path, NULL, 0, &Next);
  FreePool (Path);
  CHECK (!EFI_ERROR (Status));
  return gBS->StartImage (Next, NULL, NULL);
}
