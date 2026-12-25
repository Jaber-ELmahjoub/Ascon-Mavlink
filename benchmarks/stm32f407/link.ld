/* STM32F407VG (STM32F407G-DISC1): 1 MiB flash, 128 KiB SRAM1+2, 64 KiB CCM */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 1024K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
  CCM   (rw)  : ORIGIN = 0x10000000, LENGTH = 64K
}
SECTIONS
{
  .text : { KEEP(*(.isr_vector)) *(.text*) *(.rodata*) . = ALIGN(4); } > FLASH
  _sidata = LOADADDR(.data);
  .data : { . = ALIGN(4); _sdata = .; *(.data*) . = ALIGN(4); _edata = .; } > RAM AT> FLASH
  .bss  : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } > RAM
  . = ALIGN(8);
  _end = .;
  PROVIDE(end = .);
  /* stack at the top of SRAM (zero-wait-state, like the data) */
  _estack = ORIGIN(RAM) + LENGTH(RAM);
  /* required by picolibc (sbrk); the benchmark never allocates */
  __heap_start = _end;
  __heap_end = _estack - 0x4000;
}
