// Only for ArmVirtQemu edk2-stable202502. This revision exposes the complete
// FDT property, while the package DXE expects a pointer to its data bytes.
#include <Uefi.h>
#include <Library/FdtLib.h>

STATIC CONST VOID *
FdtGetProp (CONST VOID *Fdt, INT32 Node, CONST CHAR8 *Name, INT32 *Length)
{
  CONST FDT_PROPERTY *Property = FdtGetProperty (Fdt, Node, Name, Length);
  return (Property == NULL) ? NULL : Property->Data;
}

#include "UniXNURamDiskDxe.c"
