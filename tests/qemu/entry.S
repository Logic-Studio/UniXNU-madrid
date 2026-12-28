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

// Installed only by the QEMU Cortex-A710 timer test. Handle the IRQ slot
// of either EL1 stack. Any other exception must prevent a PASS marker.
.section .text.irq, "ax"
.balign 2048
.global madrid_timer_vectors
.hidden madrid_timer_vectors
madrid_timer_vectors:
.set slot, 0
.rept 16
  .if slot == 1 || slot == 5
    b timer_irq
  .else
    b .
  .endif
  .balign 128
  .set slot, slot + 1
.endr

timer_irq:
  stp x0, x1, [sp, #-32]!
  stp x2, x3, [sp, #16]
  mrs x0, icc_iar1_el1
  dsb sy
  mrs x1, cntv_ctl_el0
  mrs x2, cntvct_el0
  msr cntv_ctl_el0, xzr
  isb
  // Spurious interrupt IDs must never be written to EOIR.
  cmp x0, #1020
  b.hs 5f
  msr icc_eoir1_el1, x0
  isb
  mrs x3, icc_ctlr_el1
  tbz x3, #1, 5f
  msr icc_dir_el1, x0
  isb
5:
  adr x3, madrid_irq_sample
  stp x0, x1, [x3]
  str x2, [x3, #16]
  ldr x0, [x3, #24]
  add x0, x0, #1
  str x0, [x3, #24]
  dsb sy
  // Stay masked on return so the test can inspect the completed delivery.
  mrs x0, spsr_el1
  orr x0, x0, #0x80
  msr spsr_el1, x0
  ldp x2, x3, [sp, #16]
  ldp x0, x1, [sp], #32
  eret
