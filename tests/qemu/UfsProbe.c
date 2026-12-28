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
#include <Protocol/ScsiIo.h>
#include "MadridStorage.h"
#include "MadridRootTest.inc"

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
FindUnit (EFI_HANDLE Controller, UINT8 Lun, EFI_SCSI_IO_PROTOCOL **Scsi)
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
    if ((Scsi != NULL) && EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiScsiIoProtocolGuid, (VOID **)Scsi))) {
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

// Independent target for the portable SCSI reader. Permit only this
// synthetic pair's exact discovery sequence and two userdata pages.
typedef struct {
  EFI_SCSI_IO_PROTOCOL  *Scsi[2];
  EFI_BLOCK_IO_PROTOCOL *Block[2];
  UINT32                Id[2];
  UINT8                 *Sense;
  UINTN                 Requests;
} TEST_BUS;

STATIC bool
Receive (void *Context, uint64_t Generation, unsigned Lun, const uint8_t Cdb[16],
         void *Buffer, uint32_t Bytes, struct MadridScsiResult *Result)
{
  TEST_BUS                          *Bus = Context;
  EFI_SCSI_IO_SCSI_REQUEST_PACKET    Packet;
  EFI_SCSI_IO_PROTOCOL               *Device;
  EFI_BLOCK_IO_MEDIA                 *Media;
  EFI_STATUS                         Status;
  UINT8                              Command[16];
  UINTN                              Step = Bus->Requests;
  UINTN                              Disk = (Step >= 5) && (Step < 10);
  UINT64                             Lba = 0;
  UINTN                              I;
  CONST UINT32                       Blocks[] = {0, 1, 1, 4, 4, 0, 1, 1, 4, 4, 4, 3, 4, 4, 4, 4};
  CONST UINT64                       Address[] = {
    0, 1, 257824766, 2, 257824762, 0, 1, 200000, 2, 199996, 4870151, 257824759,
    4870407, 4870411, 4870663, 4870667
  };

  if ((Generation != 1) || (Step >= sizeof (Blocks) / sizeof (Blocks[0])) || (Lun != Disk * 4)) {
    return false;
  }
  Device = Bus->Scsi[Disk];
  Media = Bus->Block[Disk]->Media;
  if ((Device == NULL) || (Media == NULL) || !Media->MediaPresent ||
      (Media->MediaId != Bus->Id[Disk]) || (Device->IoAlign > SECTOR)) {
    return false;
  }
  if (Blocks[Step] == 0) {
    CONST UINT8 Expected[16] = {0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0};
    if ((Bytes != 32) || (CompareMem (Cdb, Expected, 16) != 0)) {
      return false;
    }
  } else {
    for (I = 2; I < 10; ++I) {
      Lba = (Lba << 8) | Cdb[I];
    }
    if ((Cdb[0] != 0x88) || Cdb[1] || Cdb[10] || Cdb[11] || Cdb[12] || Cdb[14] || Cdb[15] ||
        (Lba != Address[Step]) || (Cdb[13] != Blocks[Step]) || (Bytes != Blocks[Step] * SECTOR)) {
      return false;
    }
  }
  ZeroMem (&Packet, sizeof (Packet));
  ZeroMem (Bus->Sense, 32);
  CopyMem (Command, Cdb, sizeof (Command));
  Packet.Timeout = 50000000;
  Packet.InDataBuffer = Buffer;
  Packet.InTransferLength = Bytes;
  Packet.Cdb = Command;
  Packet.CdbLength = sizeof (Command);
  Packet.DataDirection = EFI_SCSI_IO_DATA_DIRECTION_READ;
  Packet.SenseData = Bus->Sense;
  Packet.SenseDataLength = 18;
  ++Bus->Requests;
  Status = Device->ExecuteScsiCommand (Device, &Packet, NULL);
  if ((Status != EFI_SUCCESS) || (Media != Bus->Block[Disk]->Media) || !Media->MediaPresent ||
      (Media->MediaId != Bus->Id[Disk])) {
    LOG ("MADRID-UFS FAIL SCSI execution");
    return false;
  }
  *Result = (struct MadridScsiResult) {Generation, Packet.InTransferLength, Lun,
                                       Packet.HostAdapterStatus, Packet.TargetStatus, Packet.SenseDataLength};
  return true;
}

EFI_STATUS EFIAPI
UefiMain (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  EFI_HANDLE Controller, Next = NULL;
  EFI_LOADED_IMAGE_PROTOCOL *Loaded;
  EFI_DEVICE_PATH_PROTOCOL *Path;
  EFI_STATUS Status;
  MEDIA Drive;
  TEST_BUS Bus = {0};
  struct MadridScsiVolume Volume = {0};
  struct MadridScsiPort Port = {1, Receive, &Bus};
  EFI_BLOCK_IO_PROTOCOL *BootIo;
  struct MadridGpt Data, Boot;
  struct MadridStorage Layout;
  UINT8 *Space, *Page, *Copy, *ScsiPage;
  UINT16 Index[128];
  UINTN I;
  const UINT64 Last = (257824761ULL - 4870151ULL) / 4;

  Controller = ConnectTestController ();
  CHECK (Controller != NULL);
  LOG ("MADRID-UFS QEMU PCI 1b36:0013 PASS");
  Space = AllocatePages (49);
  CHECK (Space != NULL);
  Page = Space + 4 * CAPTURE;
  Copy = Page + 4 * SECTOR;
  ScsiPage = Copy + 4 * CAPTURE;
  Bus.Sense = ScsiPage + 4 * SECTOR;
  Drive.Io = FindUnit (Controller, 0, &Bus.Scsi[0]);
  CHECK (Drive.Io != NULL);
  CHECK (Capture (Drive.Io, 0, 257824766, "MadridVirtDisk00", Space, &Data));
  Drive.Id = Drive.Io->Media->MediaId;
  Drive.Reads = 0;
  LOG ("MADRID-UFS LUN0 4096-byte primary and backup PASS");
  for (I = 1; I < 4; ++I) {
    CHECK (FindUnit (Controller, (UINT8)I, NULL) == NULL);
  }
  BootIo = FindUnit (Controller, 4, &Bus.Scsi[1]);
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

  Bus.Block[0] = Drive.Io;
  Bus.Block[1] = BootIo;
  Bus.Id[0] = Drive.Id;
  Bus.Id[1] = BootIo->Media->MediaId;
  CHECK (Bus.Scsi[0] && Bus.Scsi[1] && (Bus.Scsi[0] != Bus.Scsi[1]));
  CHECK (madrid_scsi_open (&Volume, 16, 1, &Port, Copy, 4 * CAPTURE, Index, 128));
  CHECK ((Bus.Requests == 10) && (CompareMem (Space, Copy, 4 * CAPTURE) == 0));
  CHECK ((Layout.first_lba == Volume.layout.first_lba) && (Layout.last_lba == Volume.layout.last_lba));
  LOG ("MADRID-UFS SCSI RC16 x2 and READ16 x8 match 81920 GPT bytes PASS");

  CHECK (madrid_userdata_read (&Layout, 1, 0, Read, &Drive, Page, 4 * SECTOR));
  CHECK (madrid_scsi_read (&Volume, 1, 0, ScsiPage, 4 * SECTOR));
  CHECK (CompareMem (Page, ScsiPage, 4 * SECTOR) == 0);
  CHECK (CompareMem (Page, TestHeader, SECTOR) == 0 && IsZeroBuffer (Page + SECTOR, 3 * SECTOR));
  CHECK (madrid_root_decode (&Volume.layout, 1, ScsiPage, SECTOR, TestHeader + 4064,
                             TestPins, &Volume.root));
  CHECK (madrid_userdata_read (&Layout, 1, Last, Read, &Drive, Page, 4 * SECTOR));
  CHECK (madrid_scsi_read (&Volume, 1, Last, ScsiPage, 4 * SECTOR));
  CHECK (CompareMem (Page, ScsiPage, 4 * SECTOR) == 0);
  for (I = 0; I < 4 * SECTOR; ++I) {
    CHECK (Page[I] == (I < 3 * SECTOR ? (UINT8)(0x61 + I / SECTOR) : 0));
  }
  CHECK (!madrid_userdata_read (&Layout, 1, Last + 1, Read, &Drive, Page, 4 * SECTOR));
  CHECK (!madrid_userdata_read (&Layout, 2, 0, Read, &Drive, Page, 4 * SECTOR));
  CHECK (Drive.Reads == 2 && IsZeroBuffer (Page, 4 * SECTOR));
  CHECK (!madrid_scsi_read (&Volume, 1, Last + 1, ScsiPage, 4 * SECTOR));
  CHECK (!madrid_scsi_read (&Volume, 2, 0, ScsiPage, 4 * SECTOR));
  CHECK (IsZeroBuffer (ScsiPage, 4 * SECTOR) && (Bus.Requests == 12));
  LOG ("MADRID-UFS SCSI READ16 x2 match Block IO first and tail PASS");
  CHECK (!madrid_root_read (&Volume, 2, 0, 0, Page, 512, ScsiPage, 4 * SECTOR));
  CHECK (!madrid_root_read (&Volume, 1, 0, 32, Page, 1024, ScsiPage, 4 * SECTOR));
  CHECK (!madrid_root_read (&Volume, 1, 1, 35, Page, 512, ScsiPage, 4 * SECTOR));
  CHECK (Bus.Requests == 12);
  CHECK (madrid_root_read (&Volume, 1, MADRID_ROOT_OS, 31, Page, 1024, ScsiPage, 4 * SECTOR));
  for (I = 0; I < 1024; ++I) {
    CHECK (Page[I] == (UINT8)(0x20 + 31 + I / 512));
  }
  CHECK (madrid_root_read (&Volume, 1, MADRID_ROOT_SYSTEM_OS, 3, Page, 4 * SECTOR, ScsiPage, 4 * SECTOR));
  for (I = 0; I < 4 * SECTOR; ++I) {
    CHECK (Page[I] == (UINT8)(0x80 + 3 + I / 512));
  }
  CHECK (madrid_scsi_close (&Volume, 1) && IsZeroBuffer (ScsiPage, 4 * SECTOR) && (Bus.Requests == 16));
  CHECK (!Volume.root.generation);
  LOG ("MADRID-UFS SHNGROOT OS and SystemOS 512-byte sectors across 16KiB pages PASS");
  FreePages (Space, 49);
  LOG ("MADRID-UFS 16KiB first, tail and stale generation PASS");

  CHECK (!EFI_ERROR (gBS->HandleProtocol (Image, &gEfiLoadedImageProtocolGuid, (VOID **)&Loaded)));
  Path = FileDevicePath (Loaded->DeviceHandle, L"\\EFI\\BOOT\\UNIXNU.EFI");
  CHECK (Path != NULL);
  Status = gBS->LoadImage (FALSE, Image, Path, NULL, 0, &Next);
  FreePool (Path);
  CHECK (!EFI_ERROR (Status));
  return gBS->StartImage (Next, NULL, NULL);
}
