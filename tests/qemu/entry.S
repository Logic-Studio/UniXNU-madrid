// Synthetic AArch64 payload for QEMU virt only. Run on an isolated test stack.
.section .text.entry, "ax"
.global _start
_start:
  msr daifset, #15
  adr x9, stack_top
  mov sp, x9
  // The static PIE is linked at zero. The builder checks every fixup
  // against the data section and rejects any non-relative relocation.
  adr x9, _start
  sub x9, x9, #0x4000
  adr x10, fixups
  adr x11, fixups_end
2:
  cmp x10, x11
  b.hs 3f
  ldr x12, [x10]
  ldr x13, [x10, #16]
  add x13, x13, x9
  str x13, [x9, x12]
  add x10, x10, #24
  b 2b
3:
  bl madrid_qemu_test
1:
  wfe
  b 1b
.section .bss.stack, "aw", %nobits
.balign 16
  .skip 0x40000
stack_top:
