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

// QEMU virt exposes PSCI through HVC when EL2 and the secure world are off.
.global madrid_psci
madrid_psci:
  hvc #0
  ret

.global madrid_second_entry
madrid_second_entry:
  msr daifset, #15
  adr x9, second_stack_top
  mov sp, x9
  // CPU0 already applied the relocations. x0 holds the PSCI context ID.
  bl madrid_qemu_secondary
4:
  dsb sy
  wfi
  b 4b
.section .bss.stack, "aw", %nobits
.balign 16
  .skip 0x40000
stack_top:
  .skip 0x4000
second_stack_top:
