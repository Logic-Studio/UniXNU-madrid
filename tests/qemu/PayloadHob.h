// ArmVirtQemu PEI test fixture only. The normal 1 GiB machines take no handoff.
// Both input regions exist only in a 2 GiB QEMU virt guest loaded by run.py.
STATIC
VOID
MadridTestPayloadHob (VOID *Fdt)
{
  STATIC EFI_GUID EntryArg = {
    0xdaee82e6, 0x8090, 0x4e72, { 0xbf, 0xb9, 0x78, 0xc1, 0x3c, 0xd4, 0xe3, 0x59 }
  };
  CONST UINT64 *Header = (CONST UINT64 *)(UINTN)0xa70ff000;
  UINT64 Address = (UINTN)Fdt;
  UINT64 Reg[2];
  INT32 Memory, Size, Chosen;
  CONST VOID *Data;

  Memory = fdt_node_offset_by_prop_value (Fdt, -1, "device_type", "memory", sizeof ("memory"));
  if (Memory < 0) {
    return;
  }
  Data = fdt_getprop (Fdt, Memory, "reg", &Size);
  if ((Data == NULL) || (Size != (INT32)sizeof (Reg))) {
    return;
  }
  CopyMem (Reg, Data, sizeof (Reg));
  if ((fdt64_to_cpu (Reg[0]) != 0x40000000) || (fdt64_to_cpu (Reg[1]) != 0x80000000)) {
    return;
  }

  BuildMemoryAllocationHob (0xa70ff000, EFI_PAGE_SIZE, EfiReservedMemoryType);
  BuildMemoryAllocationHob (0x88000000, SIZE_16MB, EfiReservedMemoryType);
  if ((Header[1] != 0x88000000) || (Header[2] < 24) || (Header[2] > SIZE_16MB)) {
    return;
  }
  // Test 1 preserves the mailbox. Test 2 uses an invalid mailbox magic and
  // explicitly supplies the FDT initrd range instead. Both use the real DXE.
  if (CompareMem (Header, "MADRIDDT", 8) == 0) {
    Chosen = fdt_path_offset (Fdt, "/chosen");
    if (Chosen == -FDT_ERR_NOTFOUND) {
      Chosen = fdt_add_subnode (Fdt, 0, "chosen");
    }
    if ((Chosen < 0) ||
        (fdt_setprop_u64 (Fdt, Chosen, "linux,initrd-start", Header[1]) != 0) ||
        (fdt_setprop_u64 (Fdt, Chosen, "linux,initrd-end", Header[1] + Header[2]) != 0)) {
      return;
    }
  } else if (CompareMem (Header, "UNXNRDK1", 8) != 0) {
    return;
  }
  BuildGuidDataHob (&EntryArg, &Address, sizeof (Address));
}
