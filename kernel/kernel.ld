ENTRY(_start)

PHDRS {
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

KERNEL_VIRT_BASE = 0xFFFFFFFF80000000;

SECTIONS {
    . = KERNEL_VIRT_BASE;

    .text ALIGN(0x1000) : {
        __text_start = .;
        *(.text.entry)
        *(.text .text.*)
        . = ALIGN(0x1000);
        __text_end = .;
    } :text

    .rodata ALIGN(0x1000) : {
        __rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(0x1000);
        __rodata_end = .;
    } :rodata

    .data ALIGN(0x1000) : {
        __data_start = .;
        *(.data .data.*)
        . = ALIGN(0x1000);
        __data_end = .;
    } :data

    .bss ALIGN(0x1000) : {
        __bss_start = .;
        *(COMMON)
        *(.bss .bss.*)
        . = ALIGN(0x1000);
        __bss_end = .;
    } :data

    __kernel_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
        *(.note .note.*)
    }
}
