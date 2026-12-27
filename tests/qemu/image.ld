ENTRY(_start)
SECTIONS {
    . = 0x4000;
    .text : { KEEP(*(.text.entry)) *(.text .text.*) }
    .rodata : { *(.rodata .rodata.*) }
    .rela.dyn : { fixups = .; *(.rela.dyn) fixups_end = .; }
    . = ALIGN(0x4000);
    data_start = .;
    .data : { *(.got .got.* .data .data.*) }
    file_end = .;
    .bss (NOLOAD) : { *(.bss .bss.* COMMON) }
    . = ALIGN(0x4000);
    memory_end = .;
    /DISCARD/ : { *(.comment .note* .eh_frame* .interp .dynamic .gnu.hash .hash .dynsym .dynstr) }
}
