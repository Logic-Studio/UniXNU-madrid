ENTRY(_entry)
SECTIONS
{
    . = 0x40200000;
    .text : { *(.text) }
    . = ALIGN(16384);
    .data : { *(.data) }
}
