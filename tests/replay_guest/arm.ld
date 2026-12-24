/* For QEMU's `virt` machine, whose RAM starts at 1 GiB. The unwind tables have the name that they have in Linux. */
ENTRY(_start)
SECTIONS {
  . = 0x40200000;
  .text : { *(.text*) }
  .rodata : { *(.rodata*) }
  . = ALIGN(4096);
  .data : { *(.data*) }
  .bss : { *(.bss*) *(COMMON) }
  .ARM.unwind_idx : { __start_unwind_idx = .; *(.ARM.exidx*) __stop_unwind_idx = .; }
  /DISCARD/ : { *(.note*) *(.comment) *(.eh_frame) *(.ARM.ex*) *(.ARM.attributes) }
}
