/* Identity-linked PVH image. Keep the note in PT_NOTE and the first load. */
ENTRY(_start_pvh)
PHDRS {
  code PT_LOAD FLAGS(5);
  note PT_NOTE FLAGS(4);
  ro PT_LOAD FLAGS(4);
  data PT_LOAD FLAGS(6);
}
SECTIONS {
  . = 0x100000;
  __text_start = .;
  .text : { KEEP(*(.text.pvh)) *(.text .text.*) } :code
  . = ALIGN(4096);
  __text_end = .;
  __rodata_start = .;
  .note.Xen : { KEEP(*(.note.Xen)) } :ro :note
  .rodata : { *(.rodata .rodata.*) *(.eh_frame*) } :ro
  . = ALIGN(4096);
  __rodata_end = .;
  __data_start = .;
  .data : { *(.data .data.*) *(.got .got.*) } :data
  .bss (NOLOAD) : ALIGN(4096) {
    __bss_start = .;
    *(.bss .bss.*) *(COMMON)
    . = ALIGN(4096);
    /* All private leaves must share the cloned 2 MiB page-table path. */
    . = ALIGN(32768);
    __vault_page = .;
    . += 4096;
    __vault_stack_guard = .;
    . += 4096;
    __vault_stack_bottom = .;
    . += 16384;
    __vault_stack_top = .;
    __bss_end = .;
    __stack_guard = .;
    . += 4096;
    __stack_bottom = .;
    . += 0x10000;
    __stack_top = .;
    __heap_guard = .;
    . += 4096;
    __heap_start = .;
    . += 0x400000;
    __heap_end = .;
  } :data
  ASSERT((__vault_page >> 21) == ((__vault_stack_top - 1) >> 21), "private leaves split")
  ASSERT(__heap_end < 0x40000000, "PVH image must fit first GiB")
  /DISCARD/ : { *(.comment) *(.note.GNU-stack) }
}
