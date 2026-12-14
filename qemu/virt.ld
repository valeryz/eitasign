/* qemu/virt.ld — the layout qemu-system-riscv32's virt machine expects.
 *
 * RAM starts at 0x80000000 and -kernel enters at the first byte, so
 * .text.init has to come first. The stack is placed after .bss and sized
 * generously: the question this harness answers is about data width, not
 * about how little stack the engine needs, and a harness that ran out of
 * stack would look exactly like the device fault being investigated.
 */
OUTPUT_ARCH(riscv)
ENTRY(_start)
MEMORY { ram (rwxa) : ORIGIN = 0x80000000, LENGTH = 64M }
SECTIONS {
  .text : { KEEP(*(.text.init)) *(.text .text.*) } > ram
  .rodata : { *(.rodata .rodata.*) *(.srodata .srodata.*) } > ram
  .data : { *(.data .data.*) *(.sdata .sdata.*) } > ram
  .bss : {
    __bss_start = .;
    *(.sbss .sbss.*) *(.bss .bss.*) *(COMMON)
    . = ALIGN(8);
    __bss_end = .;
  } > ram
  . = ALIGN(16);
  __heap_start = .;
  . = . + 8M;
  __heap_end = .;
  . = ALIGN(16);
  . = . + 1M;
  __stack_top = .;
}
