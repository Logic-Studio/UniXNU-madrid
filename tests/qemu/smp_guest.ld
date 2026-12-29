ENTRY(_start)
SECTIONS {
    . = 0x40200000;
    .text : { *(.text.entry) *(.text*) *(.rodata*) }
    . = ALIGN(16384);
    writable = .;
    .data : { *(.data*) }
    .bss (NOLOAD) : {
        *(.bss*) *(COMMON)
        . = ALIGN(16384);
        stack_base = .;
        . += 8 * 16384;
    }
    limit = .;
    ASSERT(limit <= 0x40300000, "SMP fixture exceeds a MiB")
}
