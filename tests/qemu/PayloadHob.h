// ArmVirtQemu test fixture. The host explicitly loads a packed volume into
// QEMU virt RAM and passes /chosen in an external DTB. No physical phone
// uses this producer or this allocation. Production PEI must supply its own
// independently recorded payload bounds after resolving all reservations.
#include <Library/QemuFwCfgLib.h>
#include "MadridPei.h"

STATIC VOID
MadridTestPayloadHob (VOID *Fdt)
{
  STATIC EFI_GUID EntryArg = {
    0xdaee82e6, 0x8090, 0x4e72, { 0xbf, 0xb9, 0x78, 0xc1, 0x3c, 0xd4, 0xe3, 0x59 }
  };
  STATIC EFI_GUID TestGuid = {
    0xd5787131, 0xe172, 0x4b67, { 0x88, 0x9f, 0x26, 0x6f, 0x63, 0xf1, 0xfd, 0x21 }
  };
  UINT64 Address = (UINTN)Fdt;
  UINT64 Reg[2];
  MADRID_PAYLOAD_HOB Payload, Wrong;
  FIRMWARE_CONFIG_ITEM Item;
  UINTN ConfigSize;
  UINT32 Metadata[2];
  INT32 Memory, Size, Chosen, StartLength, EndLength;
  CONST VOID *Data, *Start, *End;

  Memory = fdt_node_offset_by_prop_value (Fdt, -1, "device_type", "memory", sizeof ("memory"));
  Chosen = fdt_path_offset (Fdt, "/chosen");
  if ((Memory < 0) || (Chosen < 0)) {
    return;
  }
  Data = fdt_getprop (Fdt, Memory, "reg", &Size);
  if ((Data == NULL) || (Size != (INT32)sizeof (Reg))) {
    return;
  }
  CopyMem (Reg, Data, sizeof (Reg));
  if ((fdt64_to_cpu (Reg[0]) != 0x40000000) || (fdt64_to_cpu (Reg[1]) != 0x60000000)) {
    return;
  }
  Data = fdt_getprop (Fdt, Chosen, "madrid,crc32", &Size);
  Start = fdt_getprop (Fdt, Chosen, "linux,initrd-start", &StartLength);
  End = fdt_getprop (Fdt, Chosen, "linux,initrd-end", &EndLength);
  if ((Data == NULL) || (Size != 4) || (Start == NULL) || (End == NULL) ||
      (StartLength != EndLength) || ((StartLength != 4) && (StartLength != 8))) {
    return;
  }
  // Only the test harness owns this fw_cfg file. Nothing in the FDT
  // determines the source allocation or the bytes passed to the loader.
  if (!QemuFwCfgIsAvailable () ||
      RETURN_ERROR (QemuFwCfgFindFile ("opt/madrid/placement", &Item, &ConfigSize)) ||
      (ConfigSize != sizeof (Payload))) {
    return;
  }
  QemuFwCfgSelectItem (Item);
  QemuFwCfgReadBytes (sizeof (Payload), &Payload);
  // The V57AP collection occupies about 28 MiB after chunk compression.
  // Leave at least 32 MiB before the first test reservation at 0x64000000.
  if ((Payload.Start != 0x60000000) || (Payload.End <= Payload.Start) ||
      (Payload.End - Payload.Start > SIZE_32MB)) {
    return;
  }
  // ArmVirt copies its FDT into the PEI heap below 0x48000000. Keep the
  // entire copy below both test allocations even if PEI placement changes.
  if ((Address < 0x40000000) || (Address >= Payload.Start) ||
      (fdt_totalsize (Fdt) > Payload.Start - Address)) {
    return;
  }
  Metadata[0] = StartLength * 8;
  Metadata[1] = (UINT32)MadridPeiCell (Data, Size);
  // An intact FDT and placement do not replace the allocation record.
  if (MadridPublishPayload (&Payload, Fdt, fdt_totalsize (Fdt), Start, StartLength,
                            End, EndLength) != EFI_NOT_FOUND) {
    return;
  }
  // Private QEMU reservation space used by the host's synthetic FDT.
  // The test never touches its contents or uses it for the packed volume.
  BuildMemoryAllocationHob (0x64000000, 0x1c000000, EfiReservedMemoryType);
  BuildMemoryAllocationHob (Payload.Start, EFI_PAGES_TO_SIZE (EFI_SIZE_TO_PAGES (Payload.End - Payload.Start)),
                            EfiReservedMemoryType);
  // Exercise a distinct recorded length, an invalid cell, and replay.
  Wrong = Payload;
  --Wrong.End;
  if ((MadridPublishPayload (&Wrong, Fdt, fdt_totalsize (Fdt), Start, StartLength,
                             End, EndLength) != EFI_COMPROMISED_DATA) ||
      (MadridPublishPayload (&Payload, Fdt, fdt_totalsize (Fdt), Start, StartLength,
                             &Payload.End, EndLength) != EFI_COMPROMISED_DATA) ||
      (MadridPublishPayload (&Payload, Fdt, fdt_totalsize (Fdt), Start, StartLength,
                             End, EndLength) != EFI_SUCCESS) ||
      (MadridPublishPayload (&Payload, Fdt, fdt_totalsize (Fdt), Start, StartLength,
                             End, EndLength) != EFI_ALREADY_STARTED)) {
    return;
  }
  BuildGuidDataHob (&TestGuid, Metadata, sizeof (Metadata));
  BuildGuidDataHob (&EntryArg, &Address, sizeof (Address));
}
