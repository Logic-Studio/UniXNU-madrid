// SPDX-License-Identifier: BSD-2-Clause-Patent
// Standalone ARMv8-A CPU test. No firmware, disks, Darwin kernel or syscall implementation.
// Include the reviewed native-user.S Mach-O's first three 16 KiB pages at their link VAs.
.section .text, "ax"
.global _entry, _sync, _unexpected, _resume, _bad_level
_entry:
    mrs x9, CurrentEL
    cmp x9, #4
    b.ne _bad_level
    msr DAIFSet, #15
    adr x9, vectors
    msr vbar_el1, x9
    adr x9, sp_top
    mov sp, x9
    adr x9, l2
    msr ttbr0_el1, x9
    mov x9, #0xff
    msr mair_el1, x9
    // T0SZ=28, TG0=16K, inner-shareable WBWA, 40-bit PA. No TTBR1 walks.
    ldr x9, =0x2409cb51c
    msr tcr_el1, x9
    isb
    tlbi vmalle1
    dsb sy
    isb
    mrs x9, sctlr_el1
    orr x9, x9, #1
    msr sctlr_el1, x9
    isb
    ldr x9, =0x100014000
    msr sp_el0, x9
    ldr x9, =0x100004000
    msr elr_el1, x9
    mov x9, #0x3c0
    msr spsr_el1, x9
    // A marker, deliberately left unchanged by the first SVC.
    mov x0, #0xd93
    eret
_bad_level:
    b _bad_level
    .ltorg

.balign 2048
vectors:
    .rept 8
    b _unexpected
    .balign 128
    .endr
    b _sync
    .balign 128
    .rept 7
    b _unexpected
    .balign 128
    .endr

// Only observe AArch64 exceptions from EL0. Preserve every register on return.
_sync:
    stp x20, x21, [sp, #-16]!
    stp x22, x23, [sp, #-16]!
    stp x24, x25, [sp, #-16]!
    mrs x20, esr_el1
    mrs x21, elr_el1
    mrs x22, spsr_el1
    mrs x23, tcr_el1
    mrs x24, far_el1
    mrs x25, sctlr_el1
    lsr x20, x20, #26
    cmp x20, #0x15
    mrs x20, esr_el1
    b.ne _unexpected
_resume:
    ldp x24, x25, [sp], #16
    ldp x22, x23, [sp], #16
    ldp x20, x21, [sp], #16
    eret
_unexpected:
    b _unexpected

// 36-bit TTBR0 space, 16 KiB, L2 then L3. The 32 MiB EL1 block is inaccessible to EL0.
.section .data, "aw"
.balign 16384
l2:
    .zero 8 * 32
    .quad 0x40000701
    .zero 8 * (128 - 33)
    .quad l3 + 3
    .zero 16384 - 8 * 129
l3:
    // Header RO+XN, code RO+PXN, data RW+XN, guard, stack RW+XN.
    .quad user + 0x600000000007c3
#ifdef NO_EXEC
    .quad user + 0x4000 + 0x600000000007c3
#else
    .quad user + 0x4000 + 0x200000000007c3
#endif
#ifdef READ_ONLY_DATA
    .quad user + 0x8000 + 0x600000000007c3
#else
    .quad user + 0x8000 + 0x60000000000743
#endif
    .quad 0
    .quad user_stack + 0x60000000000743
    .zero 16384 - 8 * 5
user:
    .incbin "user", 0, 49152
user_stack:
    .zero 16384
    .zero 16384
sp_top:
