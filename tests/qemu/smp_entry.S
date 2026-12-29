// Only the synthetic virt machine. CPU_ON passes the target Aff0 in x0.
.section .text.entry, "ax"
.global _start, smp_secondary, smp_psci
_start:
    mov x0, #0
smp_secondary:
    msr daifset, #15
    adr x1, stack_base
    add x1, x1, x0, lsl #14
    add sp, x1, #16384
    adr x1, vectors
    msr vbar_el1, x1
    isb
    bl smp_main
1:  wfi
    b 1b

smp_psci:
    hvc #0
    ret

.balign 2048
vectors:
.set slot, 0
.rept 16
    .if slot == 1 || slot == 5
        b irq
    .else
        b .
    .endif
    .balign 128
    .set slot, slot + 1
.endr

// One IRQ per arm. Latch INTID + 1 relative to this core's stack so an
// actual SGI 0 can be distinguished from no interrupt.
irq:
    stp x0, x1, [sp, #-16]!
    mrs x0, icc_iar1_el1
    dsb sy
    cmp x0, #27
    b.ne 2f
    msr cntv_ctl_el0, xzr
    isb
2:  cmp x0, #1020
    b.hs 3f
    msr icc_eoir1_el1, x0
    isb
    mrs x1, icc_ctlr_el1
    tbz x1, #1, 3f
    msr icc_dir_el1, x0
    isb
3:  mrs x1, spsr_el1
    orr x1, x1, #0x80
    msr spsr_el1, x1
    add x0, x0, #1
    mov x1, sp
    and x1, x1, #-16384
    str w0, [x1]
    ldp x0, x1, [sp], #16
    eret
