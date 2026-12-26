// SPDX-License-Identifier: BSD-2-Clause-Patent
// Included only in the QEMU VirtIO translation unit. XNU 12377 keeps the
// kmem flags in vm_kern_xnu.h. Use the same MIG API as SourceRootPolicies.
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include <vm/vm_kern.h>
#include <vm/vm_map.h>
#include <vm/vm_kern_xnu.h>
#include <mach/mach_vm.h>

// The driver passes start, end, protection and set_maximum. The XNU-private
// vm_map_protect has a different parameter order and is not an IOKit API.
static inline kern_return_t vm_map_protect(vm_map_t map, vm_offset_t start, vm_offset_t end,
                                           vm_prot_t protection, boolean_t setMaximum)
{
    if (end <= start || protection != VM_PROT_READ || !setMaximum) return KERN_INVALID_ARGUMENT;
    return mach_vm_protect(map, start, end - start, setMaximum, protection);
}
